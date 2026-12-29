"""The place in an uploaded picture (validators.upload_depth.photo_location; CWE-1230).

A camera writes where a picture was taken into the file. An application that shows uploads to others as they came tells them
where its user lives. The check uploads a picture with a made-up place and one without, and reads both as a visitor without a
session. CWE-1230 (Exposure of Sensitive Information Through Metadata) is exactly that.

Confirmed when each of READ_REPEATS visitor reads of the first holds both made-up coordinates and none of the second does, in a
secret random order. Low: the reader needs the address of the picture. Two uploads, two removals.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .run_visitor import reads_follow
from .upload_leg import UploadLeg, Uploads, bytes_of, header
from .upload_probe_files import photo, same_place


def _is_picture(got: Any) -> bool:
    return got.status < 400 and (header(got, "content-type").lower().startswith("image/") or bytes_of(got)[:3] == b"\xff\xd8\xff")


class UploadPhotoValidator(UploadLeg):
    name = "upload_photo"
    finding_class = "photo_location"
    finding_classes = {"photo_location", "photo location", "picture_metadata", "picture metadata"}
    cwe = "CWE-1230"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 4        # two uploads, two removals

    async def examine(self, up: Uploads) -> ValidationResult:
        (data, place), (bare, _) = photo(), photo(False)
        first = await up.put(f"probe-{secrets.token_hex(6)}.jpg", data, "image/jpeg")
        if first is None:
            return self._not_tested("the application refused a small JPEG")
        if not await up.find(first, _is_picture):
            return self._not_tested("the uploaded picture was not found again")
        attack = await up.read(first.url, visitor=True)
        if not _is_picture(attack):
            return self._nothing("a visitor without a session is not shown the uploaded picture")
        if not same_place(bytes_of(attack), place):
            return self._nothing("the picture a visitor is shown no longer holds the place it was uploaded with")
        second = await up.put(f"probe-{secrets.token_hex(6)}.jpg", bare, "image/jpeg")
        if second is None or not await up.find(second, _is_picture):
            return self._lead("the picture kept its place, but the control picture without one was not found again")
        control = await up.read(second.url, visitor=True)

        async def told() -> bool:
            got = await up.read(first.url, visitor=True)
            return _is_picture(got) and same_place(bytes_of(got), place)

        async def silent() -> bool:
            got = await up.read(second.url, visitor=True)
            return _is_picture(got) and not same_place(bytes_of(got), place)
        if not await reads_follow([told], [silent]):
            return self._lead("the picture showed the place it was uploaded with, but not on every read, or the control showed it too")
        at = urlsplit(up.exchange.url).path
        return self._result(
            "confirmed", f"A picture uploaded at {at} still tells every visitor where it was taken ({self.cwe})", confidence=0.9,
            severity_cap="low", raw={"upload": at},
            evidence=f"A JPEG with a made-up place in its EXIF data was uploaded at {at}. Read without a session, it held both "
                     "coordinates 8 of 8 times; the same picture without a place held them 0 of 8 times (in a random order)."
        ).with_artifacts(baseline=artifact_id_of(first.out), attack=artifact_id_of(attack), controls=(artifact_id_of(control),))


__all__ = ["UploadPhotoValidator"]
