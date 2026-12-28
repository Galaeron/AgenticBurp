"""SAML signature wrapping (validators.saml_signature.wrapping, off by default).

Run by saml_signature after its own variants were all refused: the captured, validly signed
message is moved inside one that also holds an altered, unsigned copy. A service that checks the
signature on one element and reads another logs in from the copy.

The copy keeps the captured subject and issuer; one value that is not the identity differs.
Which copy was read is told by that value: a display attribute (a name, a title, a town) that the
captured login's own page shows and an anonymous read does not. In the copy it is a random marker:

  the page shows the marker           the altered copy was read: confirmed, with the controls
  it shows the captured value         the signed original was read: refused, as it should be
  no such attribute, or neither       a login that proves nothing: a lead for a person

Controls: the altered message alone (its signature kept, now wrong) must be refused, and the captured message
posted again afterwards must log in and show its own value, which also puts back a
profile the service copied from the message. The values are never printed.
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from harness.saml_surface import NS, _find_element, assertion_span, safe_parse, strip_signatures

MAX_POSTS = 5       # the altered message alone, up to three arrangements, the captured message again
_ASSERTION = f"{{{NS['saml']}}}Assertion"
_ID = re.compile(r'(\sID\s*=\s*")([^"]*)(")')
_ATTRIBUTE = re.compile(
    r'<(?:[\w.-]+:)?Attribute\b[^>]*?\sName\s*=\s*"([^"]*)"[^>]*>\s*'
    r'<(?:[\w.-]+:)?AttributeValue\b[^>]*>([^<>&]*)</(?:[\w.-]+:)?AttributeValue>\s*</', re.S)
# Attributes that only describe a person. Anything else could be who it is or what it may do.
_DISPLAY = frozenset("""displayname givenname firstname lastname surname fullname commonname cn sn nickname title
    jobtitle city locality phone telephonenumber
    urn:oid:2.5.4.3 urn:oid:2.5.4.4 urn:oid:2.5.4.42 urn:oid:2.5.4.12 urn:oid:2.5.4.7 urn:oid:2.5.4.20
    urn:oid:2.16.840.1.113730.3.1.241""".split())


# --- building (pure) -----------------------------------------------------------

@dataclass(frozen=True)
class Altered:
    """The captured message with one value changed and every signature left as it was."""
    xml: str
    what: str               # the changed field, by name
    marker: str = ""        # what the changed attribute says now; "" when no page can show the change
    value: str = ""         # what it said


def _display_name(name: str) -> str:
    low = name.strip().lower()
    return low if low.startswith("urn:oid:") else re.split(r"[/:]", low)[-1].replace("_", "").replace("-", "")


def shown_attribute(xml_text: str, identifiers: set[str], shows: Callable[[str], bool]) -> Altered | None:
    """The message with the first display attribute whose value the account's page shows
    replaced by a marker, or None."""
    span = assertion_span(xml_text)
    if span is None:
        return None
    for m in _ATTRIBUTE.finditer(xml_text, *span):
        value = m.group(2).strip()
        if (_display_name(m.group(1)) in _DISPLAY and 3 <= len(value) <= 80
                and not any(i in value.lower() or value.lower() in i for i in identifiers) and shows(value)):
            marker = "agb" + secrets.token_hex(5)
            return Altered(xml_text[:m.start(2)] + marker + xml_text[m.end(2):],
                           f"attribute {_display_name(m.group(1))}", marker, value)
    return None


def _signature_moved_around(element: str, signed: str) -> str | None:
    """`element` with its own signature now also holding `signed` (less that signature) in a
    ds:Object: the signature still names the element it was made for."""
    here, there = (_find_element(text, "Signature", NS["ds"]) for text in (element, signed))
    if here is None or there is None:
        return None
    signature = signed[there[0]:there[1]]
    close = signature.rfind("</")
    prefix = signature[close + 2:signature.rfind("Signature")]
    held = f"<{prefix}Object>{signed[:there[0]]}{signed[there[1]:]}</{prefix}Object>"
    return element[:here[0]] + signature[:close] + held + signature[close:] + element[here[1]:]


def _with_new_id(element: str) -> str:
    return _ID.sub(lambda m: m.group(1) + "_agb" + secrets.token_hex(8) + m.group(3), element, count=1)


def _around_assertion(xml_text: str, altered: str) -> dict[str, str | None]:
    (start, end), span = assertion_span(xml_text), assertion_span(altered)
    signed, copy = xml_text[start:end], _with_new_id(altered[span[0]:span[1]])
    # A signature over the whole response would no longer fit: only the assertion's stays.
    head, tail = strip_signatures(xml_text[:start]), strip_signatures(xml_text[end:])
    unsigned = strip_signatures(copy)
    nested = _signature_moved_around(copy, signed)
    return {"altered_first": head + unsigned + signed + tail, "altered_last": head + signed + unsigned + tail,
            "signed_inside_altered": None if nested is None else head + nested + tail}


def _around_response(xml_text: str, altered: str) -> dict[str, str | None]:
    signed = re.sub(r"^\s*<\?xml.*?\?>\s*", "", xml_text, flags=re.S)
    copy = _with_new_id(re.sub(r"^\s*<\?xml.*?\?>\s*", "", altered, flags=re.S))
    where, prefix = _find_element(copy, "Signature", NS["ds"]), re.match(r"<([\w.-]+:)?Response\b", copy)
    held = None
    if where is not None and prefix is not None:
        name = (prefix.group(1) or "") + "Extensions"
        held = f"{copy[:where[0]]}<{name}>{signed}</{name}>{copy[where[1]:]}"
    return {"signed_in_extensions": held, "signed_inside_altered": _signature_moved_around(copy, signed)}


def _same_account(xml_text: str, keep: tuple[str, str]) -> bool:
    """Two assertions or more, every one naming the captured subject and issuer."""
    root = safe_parse(xml_text)
    if root is None:
        return False
    named = [tuple((a.findtext(path, "", NS) or "").strip() for path in ("saml:Subject/saml:NameID", "saml:Issuer"))
             for a in root.iter(_ASSERTION)]
    return len(named) >= 2 and all(n == keep for n in named)


def arrangements(xml_text: str, altered: str, facts: dict) -> dict[str, str]:
    """name -> message, each with the signed original and the altered copy. One that would not
    parse or would name another account is left out."""
    if assertion_span(xml_text) is None or assertion_span(altered) is None:
        return {}
    built = (_around_assertion if facts.get("assertion_signed") else _around_response)(xml_text, altered)
    keep = (facts.get("name_id") or "", facts.get("issuer") or "")
    return {name: xml for name, xml in built.items() if xml is not None and _same_account(xml, keep)}


# --- running -------------------------------------------------------------------

@dataclass
class Login:
    """What saml_signature's own run established, for the arrangements to be judged against."""
    exchange: Any
    form: dict
    xml: str
    facts: dict
    identifiers: set[str]
    case_ref: str
    read_url: str
    original: Any           # the captured message's post
    page: str               # the account page its session read
    anonymous: str          # the same address read without a session
    alter: Callable[[str], tuple[str, str] | None]      # the fallback change no page shows


@dataclass
class Wrapped:
    """The outcome: `accepted` is the arrangement that proved the flaw, "" for none."""
    accepted: str = ""
    what: str = ""
    posts: int = 0
    attack: Any = None
    control: Any = None
    refused: list[str] = field(default_factory=list)
    leads: list[str] = field(default_factory=list)
    undecided: str = ""
    untested: str = ""
    left_changed: bool = False


class _Runner:
    def __init__(self, leg: Any, login: Login, out: Wrapped):
        self.leg, self.login, self.out = leg, login, out

    async def session(self, xml_text: str) -> tuple[Any, str | None, bool]:
        """(the post, the account page its session reads or None, whether that was answered)."""
        from .auth_sequence_validator import _shows_account
        login = self.login
        self.out.posts += 1
        post, cookies, _how = await self.leg._post(login.exchange, login.form, xml_text, login.case_ref)
        if post is None or not cookies:
            return post, None, post is not None
        _out, page = await self.leg._read(login.read_url, cookies)
        shown = page is not None and _shows_account(page, login.identifiers)
        return post, page.text if shown else None, page is not None

    async def run(self, altered: Altered, messages: dict[str, str]) -> None:
        out = self.out
        out.control, alone, answered = await self.session(altered.xml)
        if alone is not None or not answered:
            out.undecided = ("the altered message alone logged in, so nothing shows that a signature is needed"
                             if alone is not None else "the altered message alone got no answer")
            return
        reached = False
        for name, message in messages.items():
            post, page, answered = await self.session(message)
            reached = reached or page is not None
            if page is None:
                if answered:
                    out.refused.append(name)
                else:
                    out.undecided = f"{name} got no answer"
            elif altered.marker and altered.marker in page:
                out.accepted, out.attack = name, post
                break
            elif altered.value and altered.value in page:
                out.refused.append(name)    # logged in from the signed original
            else:
                out.leads.append(name)
        if reached:
            await self._captured_again(altered)

    async def _captured_again(self, altered: Altered) -> None:
        """The captured message still logs in and shows its own value."""
        _post, page, _answered = await self.session(self.login.xml)
        self.out.left_changed = bool(altered.marker) and (page is None or altered.marker in page)
        if self.out.accepted and (page is None or altered.marker in page or altered.value not in page):
            self.out.undecided = (f"{self.out.accepted} showed the altered value, but the captured message did not log in "
                                  f"with its own value afterwards")
            self.out.accepted = ""


async def examine(leg: Any, login: Login) -> Wrapped:
    altered = shown_attribute(login.xml, login.identifiers, lambda v: v in login.page and v not in login.anonymous)
    if altered is None and (changed := login.alter(login.xml)) is not None:
        altered = Altered(*changed)
    messages = arrangements(login.xml, altered.xml, login.facts) if altered is not None else {}
    if altered is None or not messages:
        return Wrapped(untested="no arrangement could be built that keeps the captured subject")
    out = Wrapped(what=altered.what)
    await _Runner(leg, login, out).run(altered, messages)
    return out


__all__ = ["MAX_POSTS", "Altered", "Login", "Wrapped", "arrangements", "examine", "shown_attribute"]
