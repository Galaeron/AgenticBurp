"""The platform packs: data that says how a known platform is recognised and what to look at on it.

A pack is a YAML file beside this one and holds no code. `load()` reads and checks them all; a pack that
leaves out a control, a marker or a source is refused (PackError). The proofs are the engine's
(harness/validators/platform_packs_validator.py). To add an item: a file or an entry here, and its two
test answers (harness/testing_fixtures/platform_pages.py): test_platform_packs fails until both exist.

  name, label, switch
  signs:   [{kind: header|cookie|path|text, name, pattern}]   two kinds must match in the run's captures
  fixed:   [{path, markers}]    harmless addresses, one of which decides when only one kind matched
  own_503: a pattern of the platform's own 503 (a sealed Vault): an answer like others, not a busy server
  items:   [{id, title, proof, paths, markers, json, control, class, cwe, severity, fix, source, ...}]

Proofs: page (all markers, and at least two), echo (markers with {token}, a random word of ours in the
address), setting (`setting` captures a value, which must be one of `values`), signed (a cookie made for us
carries the signature of a published example key), dump (first bytes, the read is cut there), shown (a page
of the run that a visitor is refused, answered all the same with `header`, or without a login at all;
its `markers` must stand in the captured page and in the answer), version (`setting` captures a number, from
the headers or the page; always an observation, compared with the operator's own advisory file for
`ecosystem` and `package`, never by a request).
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SIGN_KINDS = frozenset({"header", "cookie", "path", "text"})
# What each proof is compared with. An item states its control in the same words, so that none is without one.
CONTROLS = {"page": "beside_and_known_page", "setting": "beside_and_known_page", "dump": "beside_and_known_page",
            "version": "beside_and_known_page", "echo": "known_page", "signed": "made_up_key", "shown": "refused_visitor"}
CLASSES = frozenset({"platform_exposure", "auth", "crypto"})
SEVERITIES = ("info", "low", "medium", "high", "critical")
SCHEMES = frozenset({"itsdangerous_session", "cookie_signature"})


class PackError(ValueError):
    """A pack that says too little, or something the engine does not know."""


@dataclass(frozen=True)
class Sign:
    kind: str
    name: str = ""
    pattern: str = ""


@dataclass(frozen=True)
class Item:
    id: str
    title: str
    proof: str
    control: str
    cls: str
    cwe: str
    severity: str
    fix: str
    source: str
    paths: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()       # regular expressions; every one must match
    json: tuple[str, ...] = ()          # "a/b": keys a JSON answer must have
    forbid: tuple[str, ...] = ()
    status: tuple[int, ...] = (200,)
    seen: str = ""                      # an address of the run's own pages, {seen} in paths
    names: str = ""                     # captures key names for the evidence, never a value
    count: str = ""                     # "a/b": a JSON list or object whose length is told
    setting: str = ""
    values: tuple[str, ...] = ()
    scheme: str = ""
    cookie: str = ""
    keys: tuple[tuple[str, str], ...] = ()      # (what the key is, the published key)
    header: str = ""                    # shown: the header, its values in `values`
    address: str = ""                   # shown: which captured addresses, "" for all
    observation: bool = False           # told, never confirmed (a version alone)
    password_page: bool = False         # the page asks for a new password (an installer); else such a page is a login
    ecosystem: str = ""                 # version: the names its advisories stand under, both or none
    package: str = ""


@dataclass(frozen=True)
class Pack:
    name: str
    label: str
    signs: tuple[Sign, ...]
    items: tuple[Item, ...]
    fixed: tuple[tuple[str, tuple[str, ...]], ...] = field(default=())     # (path, markers)
    own_503: str = ""


def _need(ok: Any, where: str, what: str) -> None:
    if not ok:
        raise PackError(f"{where}: {what}")


def _item(where: str, raw: dict) -> Item:
    raw = dict(raw)
    where = f"{where}/{raw.get('id')}"
    raw["cls"] = raw.pop("class", "")
    raw["keys"] = tuple((str(k["what"]), str(k["key"])) for k in raw.get("keys", ()))
    for name in ("paths", "markers", "json", "forbid", "status", "values"):
        if name in raw:
            _need(isinstance(raw[name], list), where, f"{name} must be a list")
            raw[name] = tuple(raw[name])
    try:
        item = Item(**raw)
    except TypeError as e:
        raise PackError(f"{where}: {e}") from None
    _need(item.proof in CONTROLS, where, "unknown proof")
    _need(item.control == CONTROLS[item.proof], where, f"its control must be {CONTROLS[item.proof]}")
    _need(item.cls in CLASSES and item.severity in SEVERITIES, where, "unknown class or severity")
    _need(re.fullmatch(r"CWE-\d+", item.cwe), where, "a CWE number is needed")
    _need(item.title and item.fix and item.source.startswith("https://"), where, "title, fix and source are needed")
    _need(item.proof == "shown" or item.paths, where, "a path is needed")
    _need(all(p.startswith(("/", "{seen}")) for p in item.paths), where, "a path starts with / or {seen}")
    for pattern in (*item.markers, *item.forbid, item.seen, item.names, item.setting, item.address):
        re.compile(pattern.replace("{token}", "x"))
    if item.proof in ("page", "echo", "setting", "version"):
        _need(len(item.markers) + len(item.json) >= 2, where, "one marker is a word, not a page: name two")
    if item.proof == "echo":
        _need(any("{token}" in m for m in item.markers) and any("{token}" in p for p in item.paths), where,
              "the random word must be in the path and in a marker")
    if item.proof == "setting":
        _need(item.setting and item.values, where, "setting and values are needed")
    if item.proof == "version":
        _need(item.setting and item.observation, where, "a version is an observation, captured by `setting`")
        _need(bool(item.ecosystem) == bool(item.package), where, "ecosystem and package go together")
    if item.proof == "dump":
        _need(len(item.markers) == 1 and item.markers[0].startswith(r"\A"), where, "one marker, of the first bytes")
    if item.proof == "signed":
        _need(item.scheme in SCHEMES and item.cookie and item.keys, where, "scheme, cookie and keys are needed")
    if item.proof == "shown" and item.header:
        _need(item.values, where, "the header needs values")
    return item


def parse(text: str) -> Pack:
    raw = yaml.safe_load(text)
    where = str(raw.get("name"))
    signs = tuple(Sign(**s) for s in raw.get("signs", ()))
    _need(all(s.kind in SIGN_KINDS and (s.name or s.pattern) for s in signs), where, "unknown kind of sign")
    fixed = tuple((f["path"], tuple(f["markers"])) for f in raw.get("fixed") or ())
    _need(len({s.kind for s in signs}) >= 2 or (signs and fixed), where, "two kinds of signs, or one and a fixed address")
    _need(all(len(markers) >= 2 for _, markers in fixed), where, "the fixed address needs two markers")
    items = tuple(_item(where, i) for i in raw["items"])
    _need(items and len({i.id for i in items}) == len(items), where, "items with names of their own are needed")
    re.compile(raw.get("own_503", ""))
    return Pack(raw["name"], raw["label"], signs, items, fixed, raw.get("own_503", ""))


@functools.cache
def load() -> dict[str, Pack]:
    """Every pack of this folder by its name, which is also its switch in config.yaml."""
    packs = {}
    for path in sorted(Path(__file__).parent.glob("*.yaml")):
        pack = parse(path.read_text(encoding="utf-8"))
        _need(pack.name == path.stem, path.name, "the pack's name is its file's")
        packs[pack.name] = pack
    return packs
