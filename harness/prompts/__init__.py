"""Prompt text as data.

Every prompt the specialist agents send lives in a text file in this package:
`agents/<agent name>.md` holds one agent's `specialty` and `tactical_guide`, and the
top-level files hold the shared rules and the user-prompt framing. The wheel ships them
as package data (pyproject.toml).

File format: sections, each opened by a marker line `<!-- prompt-section: NAME -->`.
A section's text is every byte after its marker line up to the next marker (or the end
of the file), so leading and trailing blank lines are part of the prompt. Anything
before the first marker is a header for human readers and is never sent.

A template section names its inputs as `{{placeholder}}`. `render` fills them in one
pass (filled-in values are never scanned again) and raises PromptFileError when the
caller leaves a placeholder unfilled or passes a value no placeholder uses.
"""
from __future__ import annotations

import functools
import re
from pathlib import Path

PROMPT_DIR = Path(__file__).parent
_MARKER_RE = re.compile(r"^<!-- prompt-section: ([a-z_]+) -->\n", re.MULTILINE)
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z_]+)\}\}")


class PromptFileError(LookupError):
    """A prompt file or section is missing, or a template was filled incompletely."""


@functools.lru_cache(maxsize=None)
def _sections(relpath: str) -> dict[str, str]:
    path = PROMPT_DIR / relpath
    try:
        # Byte-exact, no newline translation: two prompts carry raw CR LF
        # characters (a `\r\n` escape in their original Python source), so
        # .gitattributes marks these files -text and nothing rewrites them.
        with path.open(encoding="utf-8", newline="") as fh:
            text = fh.read()
    except FileNotFoundError:
        raise PromptFileError(f"prompt file not found: {path}") from None
    markers = list(_MARKER_RE.finditer(text))
    if not markers:
        raise PromptFileError(f"prompt file has no '<!-- prompt-section: NAME -->' marker: {path}")
    sections: dict[str, str] = {}
    for i, m in enumerate(markers):
        end = markers[i + 1].start() if i + 1 < len(markers) else len(text)
        if m.group(1) in sections:
            raise PromptFileError(f"prompt section {m.group(1)!r} appears twice in {path}")
        sections[m.group(1)] = text[m.end():end]
    return sections


def section(relpath: str, name: str) -> str:
    """The verbatim text of section `name` in `relpath` (relative to this package)."""
    sections = _sections(relpath)
    if name not in sections:
        raise PromptFileError(f"prompt section {name!r} not found in {PROMPT_DIR / relpath}")
    return sections[name]


def common_rules() -> str:
    """The shared rules every specialist agent's system prompt starts with, on top
    of its own vulnerability-specific text: each narrow agent still has to tell
    observed evidence from inference, and may not assert confidence it cannot back
    up from the request/response text it was given (system_prompt.md)."""
    return section("system_prompt.md", "common_rules")


def agent_prompt(agent_name: str, name: str) -> str:
    """Section `name` ("specialty" or "tactical_guide") of `agents/<agent_name>.md`."""
    return section(f"agents/{agent_name}.md", name)


def placeholders(template: str) -> set[str]:
    return set(_PLACEHOLDER_RE.findall(template))


def render(template: str, /, **values: str) -> str:
    """`template` with every `{{placeholder}}` replaced by its value, in one pass."""
    wanted = placeholders(template)
    missing, unused = wanted - values.keys(), values.keys() - wanted
    if missing:
        raise PromptFileError(f"prompt template placeholder(s) left unfilled: {sorted(missing)}")
    if unused:
        raise PromptFileError(f"value(s) for no placeholder in the prompt template: {sorted(unused)}")
    return _PLACEHOLDER_RE.sub(lambda m: str(values[m.group(1)]), template)


def render_section(relpath: str, section_name: str, /, **values: str) -> str:
    return render(section(relpath, section_name), **values)
