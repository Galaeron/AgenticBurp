"""Contracts of a chain: what reading their source or their interface shows. Nothing is sent to a chain.

Shown by the file is only what stands in one function without any word that could guard it. Where a modifier, a base contract or a
function that is called could be the guard, it is a lead.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from .report import LEAD, LOOKS_LIKE, SHOWN, Note, Part, Report, Secret
from .texts import _EXAMPLE_PLACE, of_library, without_comments

_SOURCE = re.compile(r"(?m)^\s{0,20}pragma\s+solidity\b|^\s{0,20}(?:abstract\s+)?contract\s+\w{1,80}\s*(?:is\s[^{]{1,400})?\{")
_PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]{1,100});")
_UNIT = re.compile(r"\b(contract|library|interface)\s+(\w{1,80})([^{};]{0,2000})\{")
_FUNCTION = re.compile(r"\b(?:function\s*(\w{0,80})|(constructor|fallback|receive))\s*\(")
_ORIGIN = re.compile(r"\btx\s*\.\s*origin\b")
_COMPARED = re.compile(r"tx\s*\.\s*origin\s*[!=]=\s*(?!msg\s*\.\s*sender\b)[\w(]|(?<![\w.])(?!msg\s*\.\s*sender\b)[\w.\])]{1,80}\s*[!=]=\s*tx\s*\.\s*origin\b")
_DESTROY = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_OWNER = re.compile(r"(?<=[;{}])\s*(_?(?:owner|admin|governance|governor|controller))\s*=(?!=)\s*([^;]{1,200});", re.I)
_VARIABLE = re.compile(r"\baddress(?:\s+(?:payable|public|private|internal|override))*\s+(\w{1,80})\s*[;=]")
_PLAIN_WORDS = {"public", "external", "payable", "virtual", "view", "pure", "nonpayable", "constant", "returns", "override", "memory", "calldata"}
_GUARD = re.compile(r"\bmsg\s*\.\s*sender\b|\b_msgSender\b|\b_?(?:check|only|require|auth|assert|verify|enforce|is|has|init)[A-Z_]\w*\s*\(")
# Any condition: what stands behind it may happen once only, or never.
_CONDITION = re.compile(r"\b(?:if|else|while|for|try|catch|assembly|require|assert|revert)\b|\?|&&|\|\|")
# Contracts nobody puts on a chain, beside the places of texts._EXAMPLE_PLACE.
_PRACTICE = re.compile(r"(?i)(?:mock|harness|\.t|test)\.sol$|(?:^|/)mock\w*\.sol$|\.(?:md|rst)$")
_SCRIPT = re.compile(r"(?:^|/)scripts?/|\.s\.sol$")
_FAR = 1 << 64          # a key this close to 0 or to the order of the curve is a bound somebody wrote down
_KEY = re.compile(r"(?i)(?:priv(?:ate)?_?key|deployer\w{0,12}|signer\w{0,12}|accounts|wallet|secret|\bpk\b)[^\n]{0,60}?(?:[\"'\[=\s(,])(?:0x)?([0-9a-f]{64})(?![0-9a-f])")
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Keys that the test chains of Hardhat, Anvil and Ganache print for everybody (by their first digits).
_KNOWN = ("ac0974bec39a17e3", "59c6995e998f97a5", "5de4111afa1a4b94", "7c85211829409", "47e179ec19748859", "8b3a350cf5c34c91",
          "92db14e403b83dfe", "4bbbf85ce3377467", "dbda1821b80551c9", "2a871d0798f97d79", "4f3edf983ac636a6", "6cbed15c793ce57", "0123456789abcdef")
_POWERS = re.compile(r"(?i)^(?:kill|destroy|selfdestruct|shutdown|setOwner|changeOwner|setAdmin|initialize|init|mint|upgradeTo\w*|setImplementation|sweep|withdrawAll|execute|delegate\w*)$")


def _practice(path: str) -> bool:
    return bool(_EXAMPLE_PLACE.search(path) or _PRACTICE.search(path))


def _note(report: Report, note: Note, *, once: bool = False) -> None:
    """A finding in a contract. In a test, a mock, a script or a document it is a small lead at most."""
    if _practice(note.file) or _SCRIPT.search(note.file):
        note = replace(note, state=LEAD, severity="info" if note.severity == "info" else "low",
                       evidence=f"{note.evidence} It stands in a test, a mock, a script or a document.".strip())
    report.note(note, once=once)


def is_source(text: str) -> bool:
    return bool(_SOURCE.search(text, 0, 200_000))


@dataclass(frozen=True)
class _Function:
    name: str
    head: str       # what stands between the arguments and the body
    body: str
    at: int
    end: int
    unit: str
    kind: str
    arguments: tuple[str, ...]
    kept: frozenset[str]        # names of the contract's own variables

    @property
    def open(self) -> bool:
        """Callable from outside. Before Solidity 0.5 that was so without a word."""
        return not re.search(r"\b(?:internal|private)\b", self.head)

    def hides(self, name: str) -> bool:
        """Whether an argument, a result or a local variable of this name stands for the contract's own."""
        return name in self.arguments or bool(re.search(
            rf"\b(?:address|payable|I?[A-Z]\w*)(?:\s+(?:payable|memory|storage|calldata))?\s+{re.escape(name)}\s*[;=,)]", self.head + self.body))

    @property
    def builds(self) -> bool:
        return self.name in ("constructor", self.unit)

    @property
    def modifiers(self) -> list[str]:
        head = re.sub(r"\breturns\s*\([^)]*\)|\boverride\s*\([^)]*\)", " ", self.head)
        return [w for w in re.findall(r"[A-Za-z_]\w*", re.sub(r"\([^)]*\)", " ", head)) if w not in _PLAIN_WORDS]


def _closes(text: str, at: int) -> int:
    """Behind the bracket that closes the one at `at`; the end of the text when none does."""
    depth = 0
    for m in re.compile(r"[{}]" if text[at] == "{" else r"[()]").finditer(text, at):
        depth += 1 if m[0] in "{(" else -1
        if not depth:
            return m.end()
    return len(text)


def _functions(text: str) -> Iterator[_Function]:
    behind = 0
    for unit in _UNIT.finditer(text):
        if unit.start() < behind:
            continue
        behind, at = _closes(text, unit.end() - 1), unit.end()
        kept = frozenset(_VARIABLE.findall(text, at, behind))
        while m := _FUNCTION.search(text, at, behind):
            head = _closes(text, m.end() - 1)
            stop = re.compile(r"[{;]").search(text, head, behind)
            if stop is None:
                break
            at = _closes(text, stop.end() - 1) if stop[0] == "{" else stop.end()
            if stop[0] == "{":
                yield _Function(m[1] or m[2] or "", text[head:stop.start()], text[stop.start():at], m.start(), at, unit[2], unit[1],
                                tuple(re.findall(r"(\w+)\s*(?:,|\)$)", text[m.end() - 1:head])), kept)


def source(path: str, text: str, report: Report) -> None:
    code = re.sub(r'"[^"\n]*"', lambda m: '"' + " " * (len(m[0]) - 2) + '"', without_comments(text))
    if of_library(path):
        return
    report.kind = report.kind if report.kind not in ("text", "") else "Solidity source"
    breaks = [m.start() for m in re.finditer("\n", code)]

    def line(at: int) -> str:
        from bisect import bisect_right
        return f"line {bisect_right(breaks, at) + 1}"
    for m in _PRAGMA.finditer(code):
        _compiler(path, m[1].strip(), line(m.start()), report)
    for one in _functions(code):
        if one.kind != "interface":
            _judge(path, one, line, report)
    for m in _COMPARED.finditer(code):
        _note(report, Note("bfla", "CWE-477", "high", SHOWN, "tx.origin decides who may do this", path, line(m.start()),
                         "Whoever gets the owner to call any contract of theirs passes this test.", "Compare msg.sender."))
    if not _COMPARED.search(code) and (m2 := _ORIGIN.search(code)):
        report.fact(f"{path}: reads tx.origin without comparing it with an account ({line(m2.start())})")


def _judge(path: str, one: _Function, line: Any, report: Report) -> None:
    if one.builds or not one.open:
        return
    for rx, title, cwe in ((_DESTROY, "destroy the contract", "CWE-284"), (_OWNER, "take over the contract", "CWE-284")):
        m = next((m for m in rx.finditer(one.body) if rx is _DESTROY or not one.hides(m[1])), None)
        if m is None:
            continue
        before, behind = one.body[:m.start()], one.body[one.body.find(";", m.end() - 1) + 1:]
        modifiers = one.modifiers
        if _GUARD.search(before) or any(re.match(r"(?i)only|auth|initiali[sz]er|requires|is[A-Z]|when[A-Z]", w) for w in modifiers):
            continue
        calls = [w for w in re.findall(r"\b([A-Za-z_]\w*)\s*\(", before) if w not in ("if", "for", "while", "require", "assert", "revert", "catch", "address", "payable", "uint256", "emit")]
        # What follows may still take everything back.
        conditions = bool(_CONDITION.search(before) or _GUARD.search(behind) or re.search(r"\b(?:require|revert|assert|assembly)\b", behind))
        sure = not modifiers and not calls and not conditions
        if rx is _OWNER:
            # The caller has to choose the new owner, and the name has to be kept by the contract.
            chosen = re.sub(r"^(?:payable|address)\s*\(\s*|\s*\)$", "", m[2].strip())
            sure = sure and chosen in (*one.arguments, "msg.sender") and m[1] in one.kept
            if chosen.startswith("address(0") or chosen == "0":
                continue
        others = (modifiers + calls)[:4]
        doubts = ([f"{', '.join(others)} does"] if others else []) + (["a condition in it does: the first caller may do it, once"] if conditions else [])
        _note(report, Note("bfla", cwe, "critical" if sure else "medium", SHOWN if sure else LEAD,
                         f"Anyone can {title} with {one.unit}.{one.name or 'fallback'}", path, line(one.at + (m.start() if m else 0)),
                         "The function is open and nothing in it asks who calls." if sure else
                         f"Nothing in it asks who calls, unless {' or '.join(doubts)}."))


def _compiler(path: str, wanted: str, place: str, report: Report) -> None:
    exact = re.fullmatch(r"=?\s*(\d+\.\d+\.\d+)", wanted)
    if exact:
        report.part(Part("solc", exact[1], "npm", path))
    lowest = re.search(r"(?:\^|>=|=|~)?\s*(\d+)\.(\d+)", wanted)
    if lowest and (int(lowest[1]), int(lowest[2])) < (0, 8):
        ceiling = re.search(r"<\s*=?\s*0\.(\d+)", wanted)
        old = not wanted.startswith(">") or ceiling is not None and int(ceiling[1]) <= 8
        _note(report, Note("supply_chain", "CWE-1395", "low", SHOWN if old else LEAD, "Written for a compiler older than 0.8", path, place,
                         f"pragma solidity {wanted}" + ("; sums run over their limit without an error" if old else "; a newer one may have been used")), once=True)


def keys_in_scripts(path: str, text: str, report: Report) -> None:
    """A private key of a chain, by the name in front of it and by its size."""
    for number, m in enumerate(_KEY.finditer(text)):
        if number >= 200:
            return
        value = m[1].lower()
        if not _FAR < int(value, 16) < _ORDER - _FAR or len(set(value)) < 8:
            continue
        known, practice = value.startswith(_KNOWN), _practice(path)
        report.secret(Secret("Private key of a chain account", "(64 digits)", path, f"line {text.count(chr(10), 0, m.start()) + 1}",
                             "info" if known else "low" if practice else "critical", LOOKS_LIKE if known else LEAD if practice else SHOWN,
                             "a key that test chains print for everybody" if known else "it stands in a test, a mock or a document" if practice else "whether the account holds anything was not looked up"), value)


def interface(path: str, data: Any, report: Report) -> None:
    """An ABI, or the build output that holds one: the functions whose names promise power."""
    name = str(data.get("contractName") or "") if isinstance(data, dict) else ""
    rows = data.get("abi") if isinstance(data, dict) else data
    if not isinstance(rows, list) or of_library(path):
        return
    report.kind = report.kind if report.kind not in ("text", "") else "contract interface"
    functions = [r for r in rows[:5000] if isinstance(r, dict) and r.get("type") == "function" and isinstance(r.get("name"), str)]
    changing = [r["name"] for r in functions if r.get("stateMutability") not in ("view", "pure") and r.get("constant") is not True]
    powers = [n for n in changing if _POWERS.match(n)]
    if powers:
        report.note(Note("bfla", "CWE-284", "info", LEAD, "Functions to ask about: who may call them", path, name, f"{', '.join(powers[:20])}; {len(changing)} of {len(functions)} functions change something"))


__all__ = ["interface", "is_source", "keys_in_scripts", "source"]
