"""Whether an answer really shows access, for every check that compares answers.

An application may refuse with a 200: a JSON failure envelope, a "you may not see
this" page inside the site's own layout, a refusal with a fresh request id. Status
and overall similarity cannot tell those from the granted answer. `access_shown`
holds the one rule: the answer matches the granted answer, the granted answer is
itself a success, and the answer differs from every refusal seen in the same run
in the part that is the protected content (`markers`), not the shared layout.

`agrees_with_pair` is the same idea for two answers that should be equal: what
varies between two identical requests is noise and decides nothing.

Pure functions, no sends.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness.body_similarity import MATCH_THRESHOLD, similarity
from harness.intermediary_block import intermediary_block, throttled

_SCAN = 200_000
_MARKUP = re.compile(r"<(script|style)\b.*?</\1\s*>|<!--.*?-->", re.I | re.S)
_HEADING = re.compile(r"<(title|h1|h2|h3)\b[^>]*>(.*?)</\1\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]+>")
_WORD = re.compile(r"[^\W_][\w.@$-]*")

# Values that differ on every request whatever the caller may see.
_VOLATILE = re.compile(
    r"\d{4}-\d\d-\d\d[t ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:z|[+-]\d\d:?\d\d)?"
    r"|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b[0-9a-f]{16,}\b|\b\d{10,13}\b(?:\.\d+)?", re.I)

# Words that refuse. Only text that is the answer's own message is read (see
# `refusal`), so an object that merely mentions one of them is not a refusal.
_REFUSES = re.compile(
    r"access (?:is |was )?denied|no access|not (?:allowed|permitted|authori[sz]ed|entitled)|"
    r"forbidden|unauthori[sz]ed|unauthenticated|permission|insufficient (?:rights|privilege|scope)|"
    r"(?:do not|don'?t|cannot|can'?t|may not) (?:have access|access|view|see|open)|"
    r"(?:sign|log)[ -]?in (?:to|required|again|first)|(?:login|authentication|token) (?:is )?required|"
    r"please (?:sign|log)[ -]?in|not (?:logged|signed) in|session (?:has )?(?:expired|timed out)|"
    r"(?:invalid|expired|bad|malformed|missing) (?:access |bearer |auth(?:entication)? |id )?"
    r"(?:token|signature|session|credentials?|jwt)|(?:token|signature|jwt) (?:is |has |was |verification )?"
    r"(?:invalid|expired|failed|rejected|malformed)|not found|does not exist|no such", re.I)
_FAILED_WORDS = frozenset({"error", "err", "fail", "failed", "failure", "denied", "forbidden",
                           "unauthorized", "unauthorised", "rejected", "invalid", "ko", "nok"})
_OK_KEYS = frozenset({"success", "ok", "succeeded", "issuccess", "is_success", "authenticated", "authorized",
                      "allowed", "valid"})
_STATE_KEYS = frozenset({"status", "result", "state", "outcome", "code", "statuscode", "status_code"})
_ERROR_KEYS = frozenset({"error", "errors", "err", "error_code", "errorcode", "error_message", "errormessage"})
_MESSAGE_KEYS = frozenset({"message", "msg", "detail", "details", "reason", "title", "description"})
# An HTML page this short is its own message; a longer one speaks in its headings.
_SHORT_TEXT = 200


@dataclass(frozen=True)
class Shown:
    ok: bool
    why: str = ""

    def __bool__(self) -> bool:
        return self.ok


def _document(body: str):
    text = (body or "").strip()
    if text[:1] not in "{[" or not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def visible_text(body: str) -> str:
    return " ".join(_TAG.sub(" ", _MARKUP.sub(" ", (body or "")[:_SCAN])).split())


def mask_volatile(body: str) -> str:
    return _VOLATILE.sub("~", body or "")


def _failure_envelope(doc) -> str:
    """Why a JSON answer says it failed, read from its top level only."""
    if not isinstance(doc, dict):
        return ""
    for key, value in doc.items():
        name = str(key).lower()
        if name in _OK_KEYS and (value is False or str(value).lower() in ("false", "0", "no")):
            return f"{key} is false"
        if name in _ERROR_KEYS and value not in (None, "", False, 0, "0", [], {}):
            return f"it carries {key}"
        if name in _STATE_KEYS:
            if isinstance(value, str) and value.strip().lower() in _FAILED_WORDS:
                return f"{key} is {value!r}"
            if str(value).strip() in ("400", "401", "403", "404", "422", "500"):
                return f"{key} is {value}"
    return ""


def _own_message(body: str) -> str:
    """The text an answer speaks with: a JSON answer's message fields, a page's
    headings, or the whole of a short text. "" for a long page with none."""
    doc = _document(body)
    if isinstance(doc, str):
        return doc
    if isinstance(doc, dict):
        extra = [v for k, v in doc.items() if str(k).lower() in _MESSAGE_KEYS and isinstance(v, str)]
        # An object may have a title or a description of its own: a message field
        # speaks for the answer only when nothing else carries content.
        content = [k for k, v in doc.items() if str(k).lower() not in _MESSAGE_KEYS and v not in (None, "", [], {})
                   and not _VOLATILE.fullmatch(str(v)) and not _is_reference(str(k))]
        return " ".join(extra) if not content else ""
    if doc is not None:
        return ""
    text = visible_text(body)
    if len(text) <= _SHORT_TEXT:
        return text
    return " ".join(visible_text(m.group(2)) for m in _HEADING.finditer(_MARKUP.sub(" ", (body or "")[:_SCAN])))


def _is_reference(key: str) -> bool:
    """A key that names the request, not the content (requestId, traceId, timestamp)."""
    low = key.lower().replace("-", "").replace("_", "")
    return low.startswith(("request", "trace", "correlation", "time", "path", "status", "code", "nonce", "csrf"))


def refusal(status, body: str, granted_body: str | None = None) -> str:
    """Why this answer is not a grant, or "". With `granted_body`, refusing words
    anywhere in the visible text count when the granted answer does not have them."""
    if blocked := throttled(status):
        return blocked
    if not isinstance(status, int) or not 200 <= status < 300:
        return f"HTTP {status}"
    if vendor := intermediary_block(body):
        return f"a {vendor} block page"
    if failed := _failure_envelope(_document(body)):
        return f"HTTP {status} with a failure body ({failed})"
    if hit := _REFUSES.search(_own_message(body)):
        return f"HTTP {status} that says {hit.group(0).lower()!r}"
    if granted_body is not None:
        there = {m.group(0).lower() for m in _REFUSES.finditer(visible_text(granted_body))}
        for m in _REFUSES.finditer(visible_text(body)):
            if m.group(0).lower() not in there:
                return f"HTTP {status} that says {m.group(0).lower()!r}, which the granted answer does not"
    return ""


def words(body: str) -> set[str]:
    return set(_WORD.findall(mask_volatile(body).lower()))


def markers(granted: str, refusals: Iterable[str]) -> set[str]:
    """The words only the granted answer has: the protected content, without the
    layout it shares with a refusal."""
    out = words(granted)
    for body in refusals:
        out -= words(body)
    return out


def _refusing_part(granted: str, refusals: list[str]) -> str:
    """The refusing words in the short text only `granted` has, or "": a refusal page
    that differs from the not-found page is no grant. A longer own text is content
    that may mention them."""
    if _document(granted) is not None:
        return ""   # its own fields were read by refusal()
    known = {" ".join(piece.split()) for body in refusals for piece in _TAG.split(_MARKUP.sub(" ", body[:_SCAN]))}
    own = [text for piece in _TAG.split(_MARKUP.sub(" ", granted[:_SCAN]))
           if (text := " ".join(piece.split())) and text not in known]
    if len(" ".join(own)) > _SHORT_TEXT:
        return ""
    hit = _REFUSES.search(" ".join(own))
    return hit.group(0).lower() if hit else ""


def access_shown(answer: tuple, granted: tuple, refusals: Iterable[tuple] = ()) -> Shown:
    """Whether `answer` shows what `granted` shows. Each argument is (status, body);
    `refusals` are answers to requests that must not be granted (no credential, an
    object that does not exist, an invalid token). An unsent one (None) is ignored."""
    (status, body), (g_status, g_body) = answer, granted
    if why := refusal(g_status, g_body or ""):
        return Shown(False, f"the reference answer is itself not a grant: {why}")
    if why := refusal(status, body or "", g_body or ""):
        return Shown(False, f"the answer is a refusal: {why}")
    score = similarity(mask_volatile(body), mask_volatile(g_body))
    if score < MATCH_THRESHOLD:
        return Shown(False, f"the answer does not match the granted one (similarity {score:.3f})")
    seen = [r for r in refusals if r is not None and r[0]]
    if not seen:
        return Shown(True)
    wanted = markers(g_body or "", [r[1] or "" for r in seen])
    if not wanted:
        return Shown(False, "the granted answer shows nothing that a refused request does not")
    if hit := _refusing_part(g_body or "", [r[1] or "" for r in seen]):
        return Shown(False, f"what sets the reference answer apart from a refusal is itself a refusal ({hit!r})")
    found = len(words(body or "") & wanted)
    if 2 * found < len(wanted):
        return Shown(False, f"the answer has {found} of the {len(wanted)} words that set the granted "
                            "answer apart from a refusal")
    return Shown(True)


ABSENT_NUMBER, ABSENT_NAME = "999999987654321", "harness-absent-zzq9x7"


def absent_url(url: str, located: tuple | None) -> str:
    """`url` with its object id replaced by one that does not exist. `located` is
    object_id_location._locate_id's answer; without one the last path segment is
    replaced."""
    parts = urlsplit(url)

    def absent(value: str) -> str:
        return ABSENT_NUMBER if value.isdigit() else ABSENT_NAME
    if located is not None and located[0] == "query":
        pairs = [(k, absent(v) if k == located[1] else v)
                 for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        return urlunsplit(parts._replace(query=urlencode(pairs)))
    segments = parts.path.split("/")
    at = located[1] if located is not None else max(
        (i for i, s in enumerate(segments) if s), default=len(segments) - 1)
    segments[at] = absent(segments[at])
    return urlunsplit(parts._replace(path="/".join(segments)))


_PIECE = re.compile(r"[\w.:+%=/-]+|\s+|.", re.S)
_COMPARE_CAP = 50_000


def agrees_with_pair(answer: str, first: str, second: str) -> bool | None:
    """Whether `answer` equals `first` and `second` apart from what those two, sent
    alike, differ in themselves (a request id, a clock, a counter). None when the
    pair is too large or too unlike each other to say what is stable."""
    a, b = (first or "").strip(), (second or "").strip()
    answer = (answer or "").strip()
    if a == b:
        return answer == a
    if max(len(a), len(b), len(answer)) > _COMPARE_CAP:
        return None
    left, right = _PIECE.findall(a), _PIECE.findall(b)
    match = SequenceMatcher(None, left, right, autojunk=False)
    if match.ratio() < 0.5:
        return None
    pattern, stable = [], 0
    for op, i1, i2, _j1, _j2 in match.get_opcodes():
        if op == "equal":
            text = "".join(left[i1:i2])
            stable += len(text)
            pattern.append(re.escape(text))
        else:
            # Whole pieces only, and possessive: no backtracking on a long body.
            pattern.append(r"[\w.:+%=/-]*+")
    if not stable:
        return None
    return re.fullmatch("".join(pattern), answer, re.S) is not None
