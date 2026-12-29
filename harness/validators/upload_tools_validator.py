"""A picture tool that fetches an address (validators.upload_depth.file_tools; CWE-918). Practice targets only.

An application that turns an uploaded SVG into a picture hands it to a tool, and some tools fetch what the file refers to. The
check uploads an SVG whose only reference is an address of our own listener. Two kinds of control: the address as plain text, and
the very same reference inside a comment. A link preview or a scanner calls those too.

Confirmed when each of the files with a reference was called and no control was: one of each first, then WRITE_REPEATS a side in a
secret random order (call_proof.py). A server that calls by chance passes once in 1,024 times. Ten uploads, ten removals; with room for
fewer a call is a lead.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .call_proof import ANY_ADDRESS, PROVEN, closing_calls, wait_for_any
from .callback_listener import callback_listener
from .probe_leg import Stopped
from .upload_leg import SECTION, UploadLeg, Uploads, UploadSettings, bytes_of, header
from .upload_probe_files import svg_twins

WRITE_REPEATS = 4       # a side, after one of each
_ANY = "the server also called an address that stood in the file as text or in a comment: it fetches addresses it finds"


class UploadToolsValidator(UploadLeg):
    name = "upload_tools"
    finding_class = "file_tool_fetch"
    finding_classes = {"file_tool_fetch", "file tool fetch", "svg_fetch", "svg fetch"}
    cwe = "CWE-918"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.OUT_OF_BAND})
    mechanism_version = "1"
    least_writes = 4        # one of each and their removal; the proof takes 20

    def __init__(self, *, collaborator: Any = None, oob_callbacks_enabled: bool = True, **more: Any) -> None:
        super().__init__(**more)
        self._collaborator, self.oob_callbacks_enabled = collaborator, oob_callbacks_enabled

    def _room(self, up: Uploads) -> str:
        """Why the closing files cannot all go out, "" when they can."""
        assert isinstance(self.settings, UploadSettings)
        more, run = 2 * WRITE_REPEATS, self.run_context
        if len(run.probed_inputs.get(f"{SECTION}:{self.name}", ())) + more > self.settings.max_files:
            return f"the proof needs {more} more files (validators.{SECTION}.max_files)"
        # Each file is an upload and a removal, and the first two are still there.
        if run.gate.mutating_headroom(up.sender.case_ref or None, self.name)[0] < 2 * more + 2:
            return f"the proof needs 20 writes (validators.mutating_ceiling_by_check.{self.name})"
        return ""

    async def examine(self, up: Uploads) -> ValidationResult:
        listener, why = callback_listener(self._collaborator, self.oob_callbacks_enabled, up.exchange.url)
        if listener is None:
            return self._not_tested(why)
        assert isinstance(self.settings, UploadSettings)
        wait = self.settings.callback_timeout

        def picture(side: str) -> Any:
            return lambda url: svg_twins(url, side).decode()

        async def send(text: str) -> Any:
            data = text.encode()
            stored = await up.put(f"probe-{secrets.token_hex(6)}.svg", data, "image/svg+xml")
            if stored is None:
                return None
            # Read once: some tools work when the picture is asked for. The tool may have made another kind of picture of it.
            await up.find(stored, lambda got: data in bytes_of(got) or header(got, "content-type").lower().startswith("image/"))
            return stored

        token = listener.token()
        first = await send(picture("attack")(listener.url(token)))
        if first is None:
            return self._nothing("the application refused an SVG")
        if await wait_for_any(listener, [token], wait) is None:
            return self._nothing("our listener was not called")
        controls = [picture("words"), picture("signs")]
        silent = listener.token()
        control = await send(secrets.choice(controls)(listener.url(silent)))
        if control is None:
            return self._lead("our listener was called, but the control file was refused")
        if await wait_for_any(listener, [silent], wait) is not None:
            return self._nothing(_ANY)
        if why := self._room(up):
            return self._lead(f"our listener was called for the address in the picture; {why}")
        try:
            proof = await closing_calls(listener, send, picture("attack"), *controls, timeout=wait, repeats=WRITE_REPEATS)
        except Stopped as stopped:
            return self._lead(f"our listener was called for the address in the picture, but {stopped.reason}")
        if proof.verdict == ANY_ADDRESS:
            return self._nothing(_ANY)
        if proof.verdict != PROVEN:
            return self._lead(f"our listener was called for the address in the picture, but {proof.why}")
        at, n = urlsplit(up.exchange.url).path, WRITE_REPEATS + 1
        return self._result(
            "confirmed", f"The server fetches an address that an uploaded picture at {at} refers to ({self.cwe})", confidence=0.95,
            raw={"upload": at},
            evidence=f"{n} SVG files uploaded at {at} each referred to a new random address of our own listener: all {n} were called. "
                     f"{n} more held such an address as text or in a comment: none was called (in a random order)."
        ).with_artifacts(baseline=artifact_id_of(control.out), attack=artifact_id_of(first.out),
                         controls=tuple(artifact_id_of(s.out) for s in proof.controls))


__all__ = ["UploadToolsValidator"]
