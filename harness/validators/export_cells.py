"""The cells of a downloaded table as a spreadsheet program would take them (export_formula_validator.py).

A CSV or TSV is read field by field after its quotes are undone. An XLSX is read as the archive it is: formula cells
apart from text cells. Nothing is opened in an office program and nothing is computed. The file is untrusted: archive
and sheets are read up to a limit, and a sheet with a document type (entities) is not read at all.
"""
from __future__ import annotations

import csv
import io
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit
from xml.parsers import expat

MOST_BYTES = 5_000_000
_MOST_XML = 20_000_000
_MOST_PARTS = 40
_CSV_TYPE = re.compile(r"text/(?:csv|tab-separated-values|x-csv|comma-separated-values)|application/(?:x-)?csv", re.I)
_VAGUE_TYPE = re.compile(r"text/plain|application/(?:octet-stream|vnd\.ms-excel|download|force-download)|^$", re.I)
_CSV_NAME = re.compile(r"\.(?:csv|tsv)\b", re.I)
_XLSX_TYPE = "spreadsheetml.sheet"


@dataclass
class Cells:
    """`texts` are plain cells, `formulas` those a spreadsheet stores as formulas, without their leading `=`."""
    kind: str = ""              # csv | xlsx
    texts: list[str] = field(default_factory=list, repr=False)
    formulas: list[str] = field(default_factory=list, repr=False)


class _Refused(Exception):
    pass


def _header(headers: Any, name: str) -> str:
    return next((str(v) for k, v in dict(headers or {}).items() if str(k).lower() == name), "")


def kind_of(url: str, headers: Any) -> str:
    """csv or xlsx by the type and the file name the answer states; "" for anything else, JSON and HTML included."""
    stated, name = _header(headers, "content-type"), _header(headers, "content-disposition")
    if _XLSX_TYPE in stated.lower() or re.search(r"\.xlsx\b", name, re.I) and _VAGUE_TYPE.search(stated):
        return "xlsx"
    if _CSV_TYPE.search(stated) or _VAGUE_TYPE.search(stated) and (_CSV_NAME.search(name) or _CSV_NAME.search(urlsplit(url).path)):
        return "csv"
    return ""


def read(url: str, headers: Any, body: str, raw: bytes | None) -> Cells | None:
    """The cells of an export; None when the answer is none, or cannot be read."""
    kind = kind_of(url, headers)
    if kind == "csv":
        return _csv(body)
    if kind == "xlsx" and raw is not None and len(raw) <= MOST_BYTES:
        return _xlsx(raw)
    return None


def _csv(body: str) -> Cells | None:
    if len(body) > MOST_BYTES:
        return None
    text = body.lstrip("\ufeff")
    first, _, rest = text.partition("\n")
    if said := re.fullmatch(r"sep=(.)\r?", first, re.I):
        text, delimiter = rest, said[1]
    else:
        delimiter = max(",;\t|", key=first.count)
    try:
        return Cells("csv", [cell for row in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter) for cell in row])
    except csv.Error:
        return None


def _xlsx(raw: bytes) -> Cells | None:
    cells, left = Cells("xlsx"), _MOST_XML
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            parts = [i for i in archive.infolist()
                     if re.fullmatch(r"xl/(?:worksheets/[^/]+|sharedStrings)\.xml", i.filename)][:_MOST_PARTS]
            for part in parts:
                with archive.open(part) as stream:
                    data = stream.read(left + 1)
                left -= len(data)
                if left < 0:
                    return None
                _sheet(data, cells)
    except (zipfile.BadZipFile, zlib.error, expat.ExpatError, _Refused, OSError, EOFError, ValueError, RuntimeError,
            NotImplementedError):
        return None
    return cells if parts else None


def _sheet(data: bytes, cells: Cells) -> None:
    """Shared strings, inline strings and formulas of one part."""
    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True
    open_as: list[str] = []
    text: list[str] = []

    def start(name: str, _attrs: Any) -> None:
        tag = name.rpartition("}")[2]
        if tag in ("si", "is", "f"):
            open_as.append(tag)
            text.clear()

    def end(name: str) -> None:
        tag = name.rpartition("}")[2]
        if open_as and tag == open_as[-1]:
            open_as.pop()
            (cells.formulas if tag == "f" else cells.texts).append("".join(text))
            text.clear()

    def refuse(*_: Any) -> None:
        raise _Refused("a document type")
    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = lambda chunk: text.append(chunk) if open_as else None
    parser.StartDoctypeDeclHandler = refuse
    parser.Parse(data, True)


__all__ = ["Cells", "MOST_BYTES", "kind_of", "read"]
