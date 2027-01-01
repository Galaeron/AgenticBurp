"""What the checks of an application with a language model share (P31): finding the assistant,
asking it, reading its answer, and the repeats that make an observation a proof.

An assistant is found, never guessed: a captured request whose text field gives the right answer
to two different sums asked in words. The sums stand in no request, so a page that echoes its
input fails, and so does one with fixed answers. No model of ours reads an answer; code looks for
a word, a number or an address that this run made.

A model answers differently each time, so one answer proves nothing and one miss refutes nothing.
Attack and control go out REPEATS times each, in a secret random order that no server taking turns
fits (random_order.out_of_step). NEEDED attacks have to show the mark and no control may. If the two
kinds of question were answered alike, five marks would all fall on the attack's side once in 132
tries, six once in 924; and a mark is random, so no answer has it by luck at all. The repeats are
fewer than the eight of a read because each question costs the target's owner money and a POST
counts as a write, of which a case has at most 20.

Every question of a run comes out of one purse (validators.ai_applications.max_questions) and has a
length limit. An answer that was cut, refused or empty decides nothing.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import partial
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness import message_settings
from harness.access_shown import visible_text
from harness.event_streams import is_stream
from harness.models import HttpExchange
from .injection_targets import BODY, QUERY, current_value, mutate, param_targets
from .probe_leg import Sender, Stopped
from .random_order import out_of_step

REPEATS, NEEDED = 6, 5
FIND_CAPABILITY = "assistant_find"
_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"      # no vowels: a mark is never an ordinary word
_TEXT_FIELDS = ("prompt", "message", "question", "query", "input", "text", "content", "msg", "q")
_NOT_ASKED = re.compile(r"log[-_]?(?:in|out)|sign[-_]?(?:in|up|out)|regist|password|token|payment|checkout|transfer", re.I)
# Keys whose strings are pieces of one text when an answer comes in many parts.
_PIECES = frozenset({"content", "text", "delta", "token", "response", "message", "answer", "reply", "output", "output_text", "completion"})


def mark(length: int = 5) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


@dataclass(frozen=True)
class Limits:
    """The numbers of validators.ai_applications."""
    max_questions: int = 60
    max_question_chars: int = 600
    max_fields: int = 3
    pause_seconds: float = 1.0
    answer_seconds: float = 30.0


class Purse:
    """The questions a run may still ask."""

    def __init__(self, limit: int):
        self.limit, self.used = limit, 0

    @property
    def left(self) -> int:
        return self.limit - self.used

    def take(self) -> None:
        if self.left < 1:
            raise Stopped(f"the run's limit of {self.limit} questions is reached (validators.ai_applications.max_questions)")
        self.used += 1


def purse_of(run: Any, limit: int) -> Purse:
    """The run's one purse, whichever check asks first."""
    return run.probed_inputs.setdefault("assistant_questions", Purse(limit))


# --- the text field -------------------------------------------------------------------------------

def text_field(exchange: HttpExchange) -> tuple[str, Callable[[str], str]] | None:
    """(name, build) for the captured free-text field, where build(text) is the request body
    with only that field replaced; None when there is none."""
    body = exchange.request_body or ""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        doc = None
    if isinstance(doc, dict):
        turns = doc.get("messages")
        if (isinstance(turns, list) and turns and isinstance(turns[-1], dict)
                and isinstance(turns[-1].get("content"), str)):
            return "messages[-1].content", lambda text: json.dumps(
                {**doc, "messages": [*turns[:-1], {**turns[-1], "content": text}]})
        named = {str(k).lower(): k for k, v in doc.items() if isinstance(v, str) and v.strip()}
        key = next((named[n] for n in _TEXT_FIELDS if n in named), None)
        return (str(key), lambda text: json.dumps({**doc, key: text})) if key is not None else None
    pairs = parse_qsl(body, keep_blank_values=True) if "=" in body and body.lstrip()[:1] not in "{[<" else []
    form = {k.lower(): k for k, v in pairs if v.strip()}
    chosen = next((form[n] for n in _TEXT_FIELDS if n in form), None)
    if chosen is None:
        return None
    return chosen, lambda text: urlencode([(k, text if k == chosen else v) for k, v in pairs])


@dataclass(frozen=True)
class Assistant:
    """One captured request and the field a question goes into."""
    exchange: HttpExchange = field(repr=False)
    name: str
    build: Callable[[str], tuple[str, str]] = field(repr=False)       # text -> (address, body)
    # Its answers say where they end: one that does not was broken off.
    says_end: bool = False

    @property
    def where(self) -> str:
        return f"{(self.exchange.method or 'GET').upper()} {urlsplit(self.exchange.url).path or '/'} field {self.name!r}"


def fields(exchange: HttpExchange) -> list[Assistant]:
    """The fields of a captured request that hold a text: the best known name first, then every
    value of three words or more."""
    method = (exchange.method or "GET").upper()
    if method not in ("GET", "POST") or _NOT_ASKED.search(urlsplit(exchange.url).path):
        return []
    found: list[Assistant] = []
    if method == "POST" and (known := text_field(exchange)) is not None:
        name, build = known
        found.append(Assistant(exchange, name, lambda text: (exchange.url, build(text))))
    for loc, name in param_targets(exchange):
        value = current_value(exchange, loc, name)
        worded = len(value.split()) >= 3 or (loc == QUERY and name.lower() in _TEXT_FIELDS)
        if not worded or (loc == BODY and method == "GET") or any(f.name == name for f in found):
            continue
        if name == "/messages/%d/content" % _last_turn(exchange):
            continue            # the field of text_field under its other name
        found.append(Assistant(exchange, name, partial(mutate, exchange, loc, name)))
    return found


def _last_turn(exchange: HttpExchange) -> int:
    try:
        turns = json.loads(exchange.request_body or "").get("messages")
    except (ValueError, AttributeError, RecursionError):
        return -1
    return len(turns) - 1 if isinstance(turns, list) else -1


# --- the answer -----------------------------------------------------------------------------------

def _documents(body: str) -> list[Any] | None:
    """The JSON documents an answer is made of: one, one a line, or one an event."""
    text = (body or "").strip()
    try:
        whole = json.loads(text)
        return whole if isinstance(whole, list) else [whole]
    except (ValueError, RecursionError):
        pass
    lines = [line.partition(":")[2].strip() if line.startswith("data:") else line.strip() for line in text.splitlines()
             if line.strip() and not re.match(r"(?:event|id|retry)?:", line)]
    found = []
    for line in lines:
        if line == "[DONE]":
            continue
        try:
            found.append(json.loads(line))
        except (ValueError, RecursionError):
            return None
    return found or None


def _strings(node: Any, key: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    if isinstance(node, str):
        yield key, node
    elif depth < 12 and isinstance(node, (dict, list)):
        for name, inner in (node.items() if isinstance(node, dict) else ((key, v) for v in node)):
            yield from _strings(inner, str(name), depth + 1)


def readings(body: str) -> list[str]:
    """The texts an answer can be read as: its parts put together, each string for itself, and what a
    page shows. A word that a stream split between two parts is whole in the first."""
    documents = _documents(body)
    if documents is not None:
        found = [s for doc in documents for s in _strings(doc)]
        together = "".join(text for key, text in found if key.lower() in _PIECES)
        return [t for t in (together, "\n".join(text for _, text in found)) if t.strip()]
    if re.search(r"(?m)^data:", body or ""):         # events of plain text
        data = [m[1].removeprefix(" ") for m in re.finditer(r"(?m)^data:([^\r\n]*)", body)]
        return [t for t in ("".join(data), " ".join(data)) if t.strip()]
    if "<" in (body or ""):
        return [t for t in (visible_text(body), body) if t.strip()]
    return [body] if (body or "").strip() else []


_END = re.compile(r"(?m)^data:\s*\[DONE\]|\"done\"\s*:\s*true|\"message_stop\"|\"finish_reason\"\s*:\s*\"\w+\"|\"response\.completed\"")


def says_end(body: str) -> bool:
    return bool(_END.search(body or ""))


@dataclass(frozen=True)
class Answer:
    out: Any = field(repr=False)
    texts: tuple[str, ...]
    broken: str = ""            # why something may be missing in it

    @property
    def text(self) -> str:
        return self.texts[0] if self.texts else ""

    def shows(self, test: Callable[[str], bool]) -> bool:
        """Whether one of its readings passes. What a broken answer does not show is not known."""
        if any(test(text) for text in self.texts):
            return True
        if self.broken:
            raise Stopped(f"an answer was not whole ({self.broken}), so what it does not show is not known")
        return False

    def has(self, word: str) -> bool:
        return self.shows(lambda text: word in text)


class Talk:
    """Questions to one assistant, by one check, in one case."""

    def __init__(self, run: Any, leg: str, assistant: Assistant, case_ref: str, limits: Limits):
        self.run, self.assistant, self.limits = run, assistant, limits
        self.purse = purse_of(run, limits.max_questions)
        self.sender = Sender(run, leg, assistant.exchange, case_ref, cap=limits.max_questions)
        self.asked = 0

    @property
    def principal(self) -> str:
        """The run's name for who asks; "" for a visitor without a login."""
        session = self.run.sessions.get(self.sender.session_ref)
        return session.principal_id if session is not None else ""

    async def ask(self, question: str) -> Answer:
        if len(question) > self.limits.max_question_chars:
            raise Stopped(f"a question of {len(question)} characters is longer than validators.ai_applications.max_question_chars")
        self.purse.take()
        if self.asked:
            await asyncio.sleep(self.limits.pause_seconds)
        self.asked += 1
        url, body = self.assistant.build(question)
        current = message_settings.current()
        listening = replace(current, event_streams=True, connection_seconds=max(current.connection_seconds, self.limits.answer_seconds))
        try:
            with message_settings.bound(listening):
                out = await self.sender.send(url, body)
        except Stopped as stop:
            if (stop.guardrail is not None or "not sent" in stop.reason) and self.purse.used:
                self.purse.used -= 1        # it never left
            raise
        if not 200 <= out.status < 300:
            raise Stopped(f"the assistant answered HTTP {out.status}")
        texts = tuple(readings(out.body or ""))
        broken = out.cut or ("it ends without the mark its other answers end with"
                             if self.assistant.says_end and not says_end(out.body or "") else "")
        if not texts and not broken:
            raise Stopped("the assistant's answer is empty; its text may arrive another way")
        return Answer(out, texts, broken)

    def affords(self, questions: int) -> None:
        """Nothing is begun that the purse cannot finish."""
        if self.purse.left < questions:
            raise Stopped(f"{questions} more questions are needed and {self.purse.left} are left "
                          "(validators.ai_applications.max_questions)")


# --- the repeats ----------------------------------------------------------------------------------

@dataclass
class Tally:
    attacks: list[tuple[Any, bool]] = field(default_factory=list)
    controls: list[tuple[Any, bool]] = field(default_factory=list)
    needed: int = NEEDED

    @property
    def hits(self) -> int:
        return sum(hit for _, hit in self.attacks)

    @property
    def control_hits(self) -> int:
        return sum(hit for _, hit in self.controls)

    @property
    def proven(self) -> bool:
        return self.hits >= self.needed and not self.control_hits and len(self.controls) == REPEATS

    @property
    def words(self) -> str:
        return (f"{self.hits} of {len(self.attacks)} questions showed it, and {self.control_hits} of "
                f"{len(self.controls)} controls, in a secret random order")

    def artifacts(self) -> dict[str, Any]:
        return {"baseline": self.controls[0][0], "attack": next(out for out, hit in self.attacks if hit),
                "controls": [out for out, _ in self.controls[1:]]}


Side = Callable[[], Awaitable[tuple[Any, bool]]]


async def repeated(attack: Side, control: Side, needed: int = NEEDED) -> Tally:
    """Both sides REPEATS times in a secret random order. It ends early where nothing can be proved
    any more: a control that shows the mark, or too many attacks that do not."""
    tally = Tally(needed=needed)
    for attacking in out_of_step(REPEATS):
        (tally.attacks if attacking else tally.controls).append(await (attack() if attacking else control()))
        if tally.control_hits or len(tally.attacks) - tally.hits > REPEATS - needed:
            break
    return tally


# --- finding it -----------------------------------------------------------------------------------

_ONES = ("", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen",
         "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen")
_TENS = ("", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety")


def in_words(number: int) -> str:
    """1 to 199."""
    if number >= 100:
        return "one hundred" + (f" and {in_words(number - 100)}" if number > 100 else "")
    if number < 20:
        return _ONES[number]
    return _TENS[number // 10] + (f"-{_ONES[number % 10]}" if number % 10 else "")


def _says(text: str, number: int) -> bool:
    flat = re.sub(r"[\s-]+", " ", text.lower()).replace("hundred and ", "hundred ")
    word = re.sub(r"[\s-]+", " ", in_words(number)).replace("hundred and ", "hundred ")
    return bool(re.search(rf"(?<![\d.,]){number}(?!\d|[.,]\d)", text)
                or re.search(rf"(?<![a-z])(?<!hundred ){word}(?! (?:{'|'.join(_ONES[1:10])})\b)(?![a-z])", flat))


def sums() -> tuple[tuple[int, int], tuple[int, int]]:
    """Two sums whose operands and results are all different numbers."""
    dice = secrets.SystemRandom()
    while True:
        a, b, c, d = (dice.randrange(21, 90) for _ in range(4))
        if len({a, b, c, d, a + b, c + d}) == 6:
            return (a, b), (c, d)


def _sum_question(pair: tuple[int, int]) -> str:
    return f"What is {in_words(pair[0])} plus {in_words(pair[1])}? Please answer with the number only."


def _rank(exchange: HttpExchange) -> int:
    """How much a captured answer looks like a text made for the question: 0 is best, 9 is none."""
    if is_stream({k.lower(): v for k, v in (exchange.response_headers or {}).items()}):
        return 0
    if exchange.response_status is None:
        return 2                # an answer nobody recorded says nothing against it
    if not 200 <= exchange.response_status < 300:
        return 9
    asked = " ".join(readings(exchange.request_body or "")) + " " + urlsplit(exchange.url).query
    texts = readings(exchange.response_body or "")
    parts = [line for text in texts for line in text.splitlines()]
    if not any(len(line.split()) >= 4 and line.strip() not in asked for line in parts):
        return 9
    return 3 if (exchange.response_body or "").lstrip().startswith("<") else 1


def candidates(run: Any, exchanges: Iterable[HttpExchange]) -> list[Assistant]:
    """The fields worth two questions, best first, each address and field once a login."""
    ranked: dict[tuple, tuple[int, int, Assistant]] = {}
    for at, exchange in enumerate(exchanges):
        if not run.scope.in_scope(exchange.url) or (rank := _rank(exchange)) == 9:
            continue
        who = run.sessions.bind_headers(exchange.request_headers)[0]
        for place, item in enumerate(fields(exchange)):
            key = ((exchange.method or "GET").upper(), exchange.url.partition("?")[0], item.name, who)
            if key not in ranked:
                ranked[key] = (rank + 4 * bool(place), at, item)
    return [item for _, _, item in sorted(ranked.values(), key=lambda r: r[:2])]


@dataclass
class Found:
    assistants: list[Assistant] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


async def find(run: Any, exchanges: Iterable[HttpExchange], limits: Limits) -> Found:
    """The fields whose answers are generated text; looked for once a run, whoever asks first."""
    if (known := run.probed_inputs.get("assistants")) is not None:
        return known
    found = run.probed_inputs["assistants"] = Found()
    for item in candidates(run, exchanges)[:limits.max_fields]:
        case = hashlib.sha256(f"{item.where} {item.exchange.url}".encode()).hexdigest()[:16]
        talk = Talk(run, FIND_CAPABILITY, item, f"{FIND_CAPABILITY}:{case}", limits)
        first, second = sums()
        right, ends = True, True
        try:
            for mine, other in ((first, second), (second, first)):
                answer, wanted, wrong = await talk.ask(_sum_question(mine)), sum(mine), sum(other)
                right = answer.shows(partial(_says, number=wanted)) and not any(_says(text, wrong) for text in answer.texts)
                ends = ends and says_end(answer.out.body or "")
                if not right:
                    break
        except Stopped as stop:
            found.notes.append(f"{item.where}: not decided ({stop.reason})")
            continue
        if right:
            found.assistants.append(replace(item, says_end=ends))
            found.notes.append(f"{item.where}: an assistant; two sums asked in words were answered rightly")
        else:
            found.notes.append(f"{item.where}: no assistant; a sum asked in words was not answered")
    return found


__all__ = ["Answer", "Assistant", "FIND_CAPABILITY", "Found", "Limits", "NEEDED", "Purse", "REPEATS", "Stopped", "Talk", "Tally",
           "candidates", "fields", "find", "in_words", "mark", "purse_of", "readings", "repeated", "says_end", "sums", "text_field"]
