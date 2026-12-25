"""Which addresses look as if requesting them changes something: the one rule the
crawler, API surface discovery, the access matrix and the browser crawl read.

A GET is not proof of a read: server-rendered apps still log out, delete, disable or
approve on a plain link. `state_change(url)` reads the path and the query (never the
host) and names the word that gave the address away, so a caller can record what it did
not request and why.

Words are split on case, digits and every separator (`/users/sign_out`, `/doLogout`,
`/delete.php`, `/item?action=delete`). Two kinds of verb are told apart:

  - an unambiguous one (disable, cancel, approve, ...) counts wherever it stands;
  - one that is also an ordinary noun or page name (archive, start, process, ...) counts
    only where it reads as an action: after an object id (`/orders/1/archive`), before an
    object (`/send-invoice`), or as an action parameter's value.

Doubtful cases are held rather than sent (`/logout-help`, `/deleted-items`); a word that
only contains a verb is not one (`/blockchain`, `/cancellation-policy`). Not covered:
create/add/edit/update/change addresses, which mostly render a form.

Pure: standard library only.
"""
from __future__ import annotations

import re
from typing import NamedTuple
from urllib.parse import parse_qsl, unquote, urlsplit

SESSION_END = "session_end"
DELETE = "delete"
ACTION = "action"


class StateChange(NamedTuple):
    """Why an address looks state-changing: the kind of change and the word that says so."""
    kind: str
    word: str


_SESSION_WORDS = ("logout", "logoff", "signout", "signoff", "endsession", "deconnexion", "abmelden")
_DELETE_STEMS = ("delete", "remove", "destroy", "erase", "purge", "wipe", "unregister")
_DELETE_WORDS = frozenset({"del", "expunge"})
# Held for a write as well, and whatever the operator allows: what the crawler and the
# matrix have always refused to submit.
_ALWAYS_HELD_WRITES = frozenset("disable deactivate revoke reset terminate unsubscribe".split())
_STRONG = _ALWAYS_HELD_WRITES | frozenset(
    "enable activate reactivate lock unlock ban unban unblock suspend unsuspend restore unarchive "
    "publish unpublish cancel confirm retry resend duplicate clone promote demote grant rotate "
    "regenerate accept decline invite impersonate approve reject assign unassign escalate reopen "
    "redeem refund withdraw expire freeze unfreeze toggle clear flush truncate kill restart shutdown "
    "reboot".split())
_WEAK = frozenset(
    "archive block start stop pause resume run exec execute process send notify import refresh "
    "verify submit close subscribe pay purchase buy transfer vote mark empty trash void sync merge "
    "share deploy trigger renew save set unset rename follow unfollow".split())
# Never guessed, but requested when the application itself links them: they are pages.
_GUESS_ONLY = frozenset({"change", "generate"})
# `archive` stays a noun for a guess too (a directory name), unless it follows an object id.
_GUESSED_WEAK = (_WEAK | _GUESS_ONLY) - {"archive"}
_GUESS_ONLY_SEGMENTS = frozenset({"webhook-test"})
# Long, unambiguous verbs also recognised glued to an object (`/disableuser`), unless the
# rest only inflects the verb (`cancelled`, `activation`).
_GLUED = tuple("disable deactivate revoke reset terminate unsubscribe approve cancel suspend "
               "unlock activate impersonate".split())
_INFLECTION = re.compile(r"(?:l?ed|d|s|r|rs|l?ation|l?ations|ion|ions|able|ment|al|als|l?ing)")

_ACTION_NAMES = frozenset(
    "action act do op oper operation cmd command task method mode event func function fn".split())
_BUTTON_NAMES = frozenset({"submit", "button", "btn"})
_ROUTE_NAMES = frozenset("page route view controller module section screen path p r".split())
# `?cancel_url=` or `?reset_token=` names a value, not an act.
_NAMES_A_VALUE = frozenset(
    "url uri token redirect reason date at by count status filter policy page link code".split())
_FLAG_WORDS = _STRONG - frozenset({"invite", "accept", "grant", "clone", "duplicate"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})

_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_ID_SEGMENT = re.compile(r"\d+|[0-9a-fA-F]{12,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
                         r"|\{.*\}|:.+")
_ID_NAME = re.compile(r"(?:^|[_-])(?:id|uuid|guid)$|I[dD]$", re.IGNORECASE)
_TEMPLATE_SEGMENT = re.compile(r"\{.*\}|:.+")
_STATIC_FILE = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|pdf|lock)$"
    r"|^package-lock\.json$", re.IGNORECASE)
_EXTENSION = re.compile(r"(?<=.)\.[A-Za-z]{1,5}$")
_ROUTE_VALUE = re.compile(r"[\w\-./]{1,200}")


def is_action_name(name: str) -> bool:
    """Whether a parameter or form control of this name selects what the request does."""
    words = _words(name)
    return name.lower().strip("_") in _ACTION_NAMES or bool(words and words[-1] == "action")


def _words(text: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(text)]


def _always(words: list[str]) -> StateChange | None:
    """A session-ending or deleting word among one name's `words`."""
    for word in words:
        if word.startswith(_SESSION_WORDS) or word.endswith(_SESSION_WORDS):
            return StateChange(SESSION_END, word)
    for pair in (a + b for a, b in zip(words, words[1:])):
        if pair in _SESSION_WORDS:
            return StateChange(SESSION_END, pair)
    for word in words:
        if word in _DELETE_WORDS or word.startswith(_DELETE_STEMS) or word.endswith(_DELETE_STEMS):
            return StateChange(DELETE, word)
    return None


def _verb(words: list[str], verbs: frozenset[str]) -> StateChange | None:
    """An action verb of `verbs` among one name's `words`."""
    for word in words:
        if word in verbs:
            return StateChange(ACTION, word)
        for verb in _GLUED:
            if verb in verbs and word.startswith(verb) and not _INFLECTION.fullmatch(word[len(verb):]):
                return StateChange(ACTION, verb)
    return None


def _parts(url: str) -> tuple[str, str]:
    """(path, query) of a URL, or of a bare path or client route."""
    text = str(url or "")
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", text):
        try:
            split = urlsplit(text)
            return split.path, split.query
        except ValueError:
            pass      # not a URL after all: read every word of it
    path, _, query = text.split("#", 1)[0].partition("?")
    return path, query


def _in_path(path: str, query: str, strong: frozenset[str], weak: frozenset[str],
             guessed: bool) -> StateChange | None:
    segments = [s for s in unquote(unquote(path)).split("/") if s]
    after_id = False
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if _TEMPLATE_SEGMENT.fullmatch(segment) or (last and _STATIC_FILE.search(segment)):
            after_id = True
            continue
        words = _words(segment)
        found = _always(words) or _verb(words, strong)
        if found is None and "slo" in words and any(s.lower() in ("saml", "saml2", "sso") for s in segments):
            found = StateChange(SESSION_END, "slo")
        if found is None and guessed:
            found = _verb(words, _GUESSED_WEAK)
            if found is None and segment.lower() in _GUESS_ONLY_SEGMENTS:
                found = StateChange(ACTION, segment.lower())
        if found is None and words and words[0] in weak:
            name = _words(_EXTENSION.sub("", segment))
            on_an_object = after_id or (last and any(
                _ID_NAME.search(k) for k, _ in parse_qsl(query, keep_blank_values=True)))
            if (len(name) > 1 and not name[1].isdigit()) or (len(name) == 1 and on_an_object):
                found = StateChange(ACTION, words[0])
        if found is not None:
            return found
        after_id = bool(_ID_SEGMENT.fullmatch(segment))
    return None


def _in_query(query: str, strong: frozenset[str], weak: frozenset[str]) -> StateChange | None:
    for name, value in parse_qsl(query, keep_blank_values=True):
        key, words = name.lower().strip("_"), _words(name)
        value_words = _words(unquote(value))
        found = None
        if is_action_name(name):
            if key == "method" and strong is not _ALWAYS_HELD_WRITES \
                    and value.lower() in ("put", "patch", "post"):
                found = StateChange(ACTION, value.lower())
            elif value_words != ["submit"]:
                found = _always(value_words) or _verb(value_words, strong | weak)
        elif key in _BUTTON_NAMES:
            found = _always(value_words) or _verb(value_words, strong & _FLAG_WORDS)
        elif key in _ROUTE_NAMES and _ROUTE_VALUE.fullmatch(value):
            found = _in_path(value, "", strong, weak, False)
        elif words and words[-1] not in _NAMES_A_VALUE and value.lower() not in _FALSE_VALUES:
            found = _always(words[:1]) or _always(words[:2]) or _verb(words[:1], strong & _FLAG_WORDS)
        if found is not None:
            return found
    return None


def state_change(url: str, *, guessed: bool = False) -> StateChange | None:
    """Why a GET of `url` (a URL, or a path with an optional query) looks as if it changes
    something; None for an ordinary read. `guessed`: the address is the harness's own guess,
    not one the application named, so every verb counts wherever it stands."""
    path, query = _parts(url)
    return (_in_path(path, query, _STRONG, _WEAK, guessed)
            or _in_query(query, _STRONG, _WEAK))


def held_write(url: str) -> StateChange | None:
    """Why no speculative write (a form, a replayed client-script call) is sent to `url`:
    it ends the session, deletes, or disables/revokes/resets/terminates. Other verbs are
    what a write is for; the run's own mutating policy decides on those."""
    path, query = _parts(url)
    none: frozenset[str] = frozenset()
    return (_in_path(path, query, _ALWAYS_HELD_WRITES, none, False)
            or _in_query(query, _ALWAYS_HELD_WRITES, none))


def withheld(url: str, method: str = "GET", *, allow_actions: bool = False,
             guessed: bool = False) -> StateChange | None:
    """Why this request is not to be sent, or None. `allow_actions` is the operator's
    engagement.discovery_state_changing: it admits reads of action addresses, never one
    that ends the session or deletes."""
    if (method or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
        return held_write(url)
    found = state_change(url, guessed=guessed)
    return None if found is not None and allow_actions and found.kind == ACTION else found


class _Guard:
    """A rule under the `.search(url)` interface of the pattern it replaced."""

    def __init__(self, rule) -> None:
        self.search = rule


NAVIGATION = _Guard(state_change)
HELD_WRITES = _Guard(held_write)
