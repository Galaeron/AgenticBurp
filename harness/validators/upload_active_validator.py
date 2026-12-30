"""A file the server computes (validators.upload_depth.active_content; CWE-434). Practice targets only.

The check uploads three files in the language the application's own captures show, each of which prints the product of two random
numbers, and each once more under a .txt name. A file prints that sum and does nothing else: no command, no file, no connection.

Confirmed when each of the first three gave its product between its two random words and never its own text, and each of the other
three gave its text and never the product, on READ_REPEATS reads a side in a secret random order. A server that computes every
file, whatever its name, is a lead: a page that works out what it is given does so too. Six uploads, six removals.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .page_language import page_language
from .random_order import out_of_step
from .run_visitor import reads_follow
from .upload_leg import Stored, UploadLeg, Uploads, bytes_of
from .upload_probe_files import LANGUAGES, Computed

A_SIDE = 3


class UploadActiveValidator(UploadLeg):
    name = "upload_active"
    finding_class = "active_upload"
    finding_classes = {"active_upload", "active upload", "executable_upload", "executable upload"}
    cwe = "CWE-434"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 4 * A_SIDE       # an upload and a removal for each file, three files a side

    async def examine(self, up: Uploads) -> ValidationResult:
        language = page_language(self.run_context, up.exchange)
        if not language:
            return self._not_tested("no captured answer shows a language of the server (PHP, JSP, ASP.NET, ASP)")
        ending = LANGUAGES[language][0]
        values = {True: [Computed() for _ in range(A_SIDE)], False: []}
        values[False] = list(values[True])      # the same files under a harmless name

        def shows(value: Computed, computed: bool) -> Any:
            wanted, other = (value.result, value.code(language)) if computed else (value.text(language), value.result)
            return lambda out: wanted.encode() in bytes_of(out) and other.encode() not in bytes_of(out)
        found: dict[bool, list[tuple[Stored, Any]]] = {True: [], False: []}
        for active in out_of_step(A_SIDE):
            value = values[active][len(found[active])]
            stored = await up.put(f"probe-{secrets.token_hex(6)}{ending if active else '.txt'}", value.text(language).encode(), "text/plain")
            fits = shows(value, active)
            if stored is not None and await up.find(stored, fits):
                found[active].append((stored, fits))
            elif active:
                return self._nothing(f"the application refused a file named {ending}" if stored is None else
                                     f"no address gave the product a {ending} file prints")
            elif found[True]:
                return self._lead(f"a {ending} file was computed, but the same text named .txt was not served as text")
            else:
                return self._nothing("a text file was not served as it was uploaded, so there is no control")

        def reads(active: bool) -> list[Any]:
            def one(stored: Stored, fits: Any) -> Any:
                async def read() -> bool:
                    got = await up.read(stored.url)
                    return got.status < 400 and fits(got)
                return read
            return [one(*pair) for pair in found[active]]
        if not await reads_follow(reads(True), reads(False)):
            return self._lead(f"a {ending} file was computed, but not on every read, or a .txt file was as well")
        at, (first, _), value = urlsplit(up.exchange.url).path, found[True][0], values[True][0]
        return self._result(
            "confirmed", f"A file uploaded at {at} is run by the server ({language}, {self.cwe})", confidence=0.97, impact_facts={"code_execution": True},
            raw={"upload": at, "served": urlsplit(first.url).path, "language": language},
            evidence=f"{A_SIDE} files named {ending} were uploaded at {at}. Each held two random numbers and no product; read again, the "
                     f"first gave {value.result}, the product of {value.a} and {value.b}, and not its own text. The same files named "
                     ".txt came back as text. 8 of 8 reads a side agreed (in a random order)."
        ).with_artifacts(baseline=artifact_id_of(first.out), attack=artifact_id_of(first.got),
                         controls=tuple(artifact_id_of(s.got) for s, _ in found[False]))


__all__ = ["UploadActiveValidator"]
