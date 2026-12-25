"""Sites served at the target's address under another host name (hidden_inputs, part C).

Which names: those the scope list spells out, and those the target gave itself (its
certificate, a redirect, a link) when they are in scope. No name is guessed, and one out
of scope is listed by nobody and sent nowhere. The transport checks the same again
(run_context_send.host_name_refusal).

A name counts when one fact of its answer, fixed beforehand, holds for 12 requests with the
name and for none of 12 with a random name in the same domain, in secret random order
(answer_difference.prove). A server that answers any name alike, or changes by itself, has
no such fact; one that changes at random gets past once in 2.7 million names.

Requests are GET /, without credentials, and follow no redirect.
"""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Iterable
from urllib.parse import urlsplit

from harness import scope_lock
from harness.answer_difference import CHANCE, TESTS, Answer, Reference, any_name_marks, describe, pick, prove
from harness.hidden_names import random_like

__all__ = ["candidate_names", "examine", "linked_hosts"]

MAX_NAMES = 20
_LINK = re.compile(r"(?:https?:)?//([A-Za-z0-9.-]{1,253})(?![A-Za-z0-9.@-])")
_MAX_TEXT = 200_000

AskHost = Callable[[str, bool], Awaitable[Answer]]


def linked_hosts(text: str) -> list[str]:
    """The host names of absolute links in a page or a script."""
    return list(dict.fromkeys(m[1].lower() for m in _LINK.finditer((text or "")[:_MAX_TEXT])))[:200]


def candidate_names(base_url: str, scope_entries: Iterable, named: dict[str, str],
                    in_scope: Callable[[str], bool]) -> dict[str, str]:
    """Host name -> where it comes from, for each name that may be asked for at `base_url`."""
    base = scope_lock.parse_scope_url(base_url)
    if base is None:
        return {}
    found: dict[str, str] = {}
    entries = [scope_lock.parse_scope_entry(e) for e in scope_entries if isinstance(e, str)]
    listed = {e.host: "scope" for e in entries if e is not None and e.host and not e.subdomains}
    for host, source in [*sorted(listed.items()), *named.items()]:
        name = scope_lock.canonical_host(host) or ""
        # An address, a bare word and the site already under test are no other site's name.
        if (name.rpartition(".")[2].isdigit() or "." not in name or ":" in name or name.endswith(".")
                or name == base.host or name in found):
            continue
        if in_scope(urlsplit(base_url)._replace(
                netloc=f"{name}:{base.port}" if base.explicit_port else name, path="/", query="").geturl()):
            found[name] = source
    return dict(list(found.items())[:MAX_NAMES])


def random_host(name: str) -> str:
    """A random name in the domain of `name` (of `example.com`: below it)."""
    label, _, domain = name.partition(".")
    if "." not in domain:
        domain = name
    return f"{random_like(label, (label,))}.{domain}"


async def examine(name: str, ask: AskHost) -> dict | None:
    """The proof that `name` is a site of its own at this address, or None. `ask(host,
    random)` sends one request; what it raises ends the search."""
    words = (name, name.partition(".")[0])

    async def stranger(host: str = "") -> Answer:
        return (await ask(host or random_host(name), True)).about_too(words)
    reference = Reference()
    for _ in range(2):
        reference.add(await stranger())
    first = reference.differences(await ask(name, False))
    if not first:
        return None
    second = await ask(name, False)
    facts = first & reference.differences(second)
    if not facts or second.refused:
        return None

    async def twice() -> tuple[Answer, Answer]:
        same = random_host(name)
        return await stranger(same), await stranger(same)
    marks = await any_name_marks(twice)
    facts = {f for f in facts if f[0] not in marks}
    if not facts:
        return None
    fact = pick(facts)
    answer = await prove(fact, test=lambda: ask(name, False), control=stranger)
    if answer is None:
        return None
    return {"host": name, "status": answer.status, "changed": describe(fact), "with_name": TESTS,
            "with_random_names": TESTS, "chance": f"1 in {CHANCE}"}
