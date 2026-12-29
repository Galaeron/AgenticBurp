"""A per-folder settings file among the uploads (validators.upload_depth.server_settings; CWE-434). Practice targets only.

Apache reads .htaccess and IIS web.config in the folder they serve from. An application that stores a file of that name next to
its uploads lets whoever uploads it change how the server treats the others. The check gives one made-up extension the type plain
text, with a random parameter that shows whose setting it was; it never makes a file run.

Confirmed when, for a file of the run with that extension, each of ROUNDS settings files put its own new parameter into the
type and the parameter was gone after the removal, and none of ROUNDS files with the same text under a harmless name did, in a
secret random order. At most seven uploads and seven removals.

A settings file that was there before cannot be put back by a DELETE. So unless its address answers 404 before, the target must
be marked resettable; IIS answers 404 for one that is there, so it always must. One that can be read is never written over.
"""
from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from harness import guardrails

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .random_order import out_of_step
from .upload_leg import Stored, UploadLeg, Uploads, bytes_of, header
from .upload_probe_files import settings_text
from .value_probe import word

ROUNDS = 3
# IIS notices a changed settings file a moment later.
_IIS_READS, _IIS_WAIT = 4, 0.5


@dataclass
class _Folder:
    """The folder the uploads are served from, and the run's file in it whose type is watched."""
    up: Uploads
    server: str
    at: str             # the address without the last slash
    watched: Stored
    before: int = 404   # what the settings file's address answered before

    @property
    def settings_at(self) -> str:
        return f"{self.at}/{settings_text(self.server, '', '')[0]}"

    async def look(self, value: str, wanted: bool = True) -> Any:
        """The watched file; IIS is asked again until its type holds the parameter, or holds it no longer."""
        for turn in range(_IIS_READS if self.server == "iis" else 1):
            if turn:
                await asyncio.sleep(_IIS_WAIT)
            got = await self.up.read(self.watched.url)
            if self.shows(got, value) is wanted:
                break
        return got

    @staticmethod
    def shows(got: Any, value: str) -> bool:
        return got.status < 400 and f"probe={value}" in header(got, "content-type")

    def serves(self, got: Any) -> bool:
        return got.status < 400 and bytes_of(got) == self.watched.data


class UploadSettingsValidator(UploadLeg):
    name = "upload_settings"
    finding_class = "upload_server_settings"
    finding_classes = {"upload_server_settings", "upload server settings", "htaccess upload", "web.config upload"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 14       # seven uploads, seven removals

    async def examine(self, up: Uploads) -> ValidationResult:
        extension = f".p{secrets.token_hex(3)}"
        watched = await up.put(f"probe-{secrets.token_hex(6)}{extension}", f"{word()}\n".encode(), "text/plain")
        if watched is None:
            return self._not_tested("the application refused a text file with a made-up extension")
        if not await up.find(watched, lambda got: bytes_of(got) == watched.data):
            return self._not_tested("the uploaded text file was not found again")
        above, _, last = watched.url.rpartition("/")
        if urlsplit(watched.url).query or unquote(last) != watched.name:
            return self._nothing("the application does not serve an upload under the name it came with")
        folder = _Folder(up, "iis" if "iis" in header(watched.got, "server").lower() else "apache", above, watched)
        folder.before = (await up.read(folder.settings_at)).status
        if folder.before < 400:
            return self._not_tested("the folder already serves a settings file, or something else, at that address")
        if not up.resettable and (folder.server == "iis" or folder.before != 404):
            why = "whether the folder already has a settings file cannot be told, and the target is not marked resettable"
            return self._not_tested(why, guardrails.make("policy_other", reason=why))
        return await self._rounds(folder, extension)

    async def _rounds(self, folder: _Folder, extension: str) -> ValidationResult:
        order = out_of_step(ROUNDS)
        if not order[0]:            # a settings file first: most targets end with it
            order = [not attacking for attacking in order]
        attack: Any = None
        controls: list[Any] = []
        for attacking in order:
            value = word()
            got, why = await (self._with_settings if attacking else self._harmless)(folder, extension, value)
            if why:
                return self._nothing(why) if attack is None and attacking and got is None else self._lead(why)
            if attacking:
                attack = got
            else:
                controls.append(got)
        up, name = folder.up, folder.settings_at.rpartition("/")[2]
        at = urlsplit(up.exchange.url).path
        note = "" if folder.before == 404 and folder.server != "iis" else (
            f" The address of {name} answered {folder.before} before, so whether the folder had one cannot be told: reset the target.")
        return self._result(
            "confirmed", f"A settings file uploaded at {at} changes how the server treats the folder ({self.cwe})", confidence=0.9,
            raw={"upload": at, "file": name},
            evidence=f"Each of {ROUNDS} files named {name} gave a made-up extension a type with a new random parameter; it was gone "
                     f"after the removal. The same text under a harmless name changed nothing, {ROUNDS} of {ROUNDS} times (in a "
                     f"random order).{note}"
        ).with_artifacts(baseline=artifact_id_of(folder.watched.got), attack=artifact_id_of(attack),
                         controls=tuple(map(artifact_id_of, controls)))

    async def _with_settings(self, folder: _Folder, extension: str, value: str) -> tuple[Any, str]:
        """(the read that showed the setting, "") or (what was read, why this is no proof); None: no effect at all."""
        up = folder.up
        name, text = settings_text(folder.server, extension, value)
        stored = await up.put(name, text.encode(), "text/plain")
        if stored is None:
            return None, f"the application refuses a file named {name}"
        effect = False

        async def gone() -> bool:
            """The address may answer the same whether the file is there or not; the watched file tells."""
            told = effect or stored.got is not None
            now, again = await up.read(stored.url or folder.settings_at), await folder.look(value, False)
            return told and now.status >= 400 and folder.serves(again) and not folder.shows(again, value)
        stored.gone = gone
        got = await folder.look(value)
        effect = folder.shows(got, value) or got.status >= 500
        if effect:
            stored.url = folder.settings_at
        else:
            await up.find(stored, lambda seen: bytes_of(seen) == stored.data)
        removed = await up.remove(stored)
        if got.status >= 500:
            return got, f"the server reads an uploaded {name}, but does not let it set a type: the folder answered {got.status}"
        if not effect:
            return None, f"an uploaded {name} did not change the type of the file beside it"
        return got, "" if removed else f"an uploaded {name} set the type of the file beside it, but the file or its effect stayed"

    async def _harmless(self, folder: _Folder, extension: str, value: str) -> tuple[Any, str]:
        up = folder.up
        stored = await up.put(f"probe-{secrets.token_hex(6)}.txt", settings_text(folder.server, extension, value)[1].encode(), "text/plain")
        if stored is None or not await up.find(stored, lambda seen: bytes_of(seen) == stored.data):
            return None, "a settings file took effect, but the control file with the same text was not found again"
        got = await folder.look(value, False)
        if not folder.serves(got) or folder.shows(got, value):
            return got, "the same text under a harmless name changed the type too"
        await up.remove(stored)
        return got, ""


__all__ = ["UploadSettingsValidator"]
