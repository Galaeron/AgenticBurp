"""reflection_context_validation's judge: does a reflected XSS payload execute?

Ported from the Burp extension's XssPayloadLogic.classify: the Burp arm sends each payload with a fresh canary and posts
what came back; this module decides the verdict.

Proof is bound to the injected payload: a confirmation
needs the whole rendered payload, unique canary included, to appear raw in the
body at a position where the HTML/JS parser would execute it. A page that merely
contains a ``<script>`` tag of its own, or echoes the payload inside a textarea,
comment or string literal, is not proof. The plain echo payload proves nothing
about escaping and never confirms.

The tokenizer is deliberately small: enough to tell text, the inside of a tag
(and of a quoted or unquoted attribute value, with the attribute's name),
comments and raw-text elements apart. It is not a full HTML5 parser; where it
is unsure it stays in a non-executable mode rather than guessing executable.
Pure functions, no I/O.
"""
from __future__ import annotations

from typing import Optional

# Where a payload has to land for its breakout to execute.
HTML_TAG_BREAKOUT = "HTML_TAG_BREAKOUT"
"""The payload's own <script> tag must open in HTML text (after closing any quoted attribute and tag)."""
JS_SINGLE_QUOTED_STRING = "JS_SINGLE_QUOTED_STRING"
"""The payload's leading quote must close a single-quoted string in script the browser runs: a <script>
block, an event-handler attribute value, or a javascript: URL in an attribute that navigates to it."""
DOUBLE_QUOTED_ATTRIBUTE = "DOUBLE_QUOTED_ATTRIBUTE"
"""The payload's leading quote must close a double-quoted attribute value inside an opening tag."""
ECHO = "ECHO"
"""Plain echo: proves nothing about escaping, never confirmed."""

CANARY_SLOT = "__C__"

# The payload templates the Burp arm sends (XssPayloads.java), with the context
# each must land in to execute. A template not listed here is judged as ECHO.
PAYLOAD_CONTEXTS: dict[str, str] = {
    '"><script>__C__</script>': HTML_TAG_BREAKOUT,        # tag breakout
    "'-__C__-'": JS_SINGLE_QUOTED_STRING,                  # JS string breakout
    '"onmouseover="__C__': DOUBLE_QUOTED_ATTRIBUTE,       # event-handler injection, no new tag
    "__C__": ECHO,                                         # plain echo probe, kept last by the arm
}

CONFIRMED = "confirmed"
SUPPORTED = "supported"
REJECTED = "rejected"

# The JavaScript MIME type essences (MIME Sniffing): a script of one of these types runs as a classic script.
_JAVASCRIPT_MIME_TYPES = frozenset({
    "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
    "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
    "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
    "text/x-ecmascript", "text/x-javascript"})

# Elements whose content the HTML parser reads as text up to the matching end tag.
_RAW_TEXT_ELEMENTS = frozenset({
    "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"})

# Event-handler content attributes: the browser compiles their value as script. A fixed
# list rather than any "on*" name, so a custom attribute that merely starts with "on" is
# not read as script.
_EVENT_HANDLER_ATTRIBUTES = frozenset({
    "onabort", "onafterprint", "onanimationend", "onanimationiteration", "onanimationstart",
    "onauxclick", "onbeforeinput", "onbeforeprint", "onbeforeunload", "onblur", "oncancel",
    "oncanplay", "oncanplaythrough", "onchange", "onclick", "onclose", "oncontextmenu", "oncopy",
    "oncuechange", "oncut", "ondblclick", "ondrag", "ondragend", "ondragenter", "ondragleave",
    "ondragover", "ondragstart", "ondrop", "ondurationchange", "onemptied", "onended", "onerror",
    "onfocus", "onfocusin", "onfocusout", "onformdata", "onhashchange", "oninput", "oninvalid",
    "onkeydown", "onkeypress", "onkeyup", "onload", "onloadeddata", "onloadedmetadata",
    "onloadstart", "onmessage", "onmousedown", "onmouseenter", "onmouseleave", "onmousemove",
    "onmouseout", "onmouseover", "onmouseup", "onoffline", "ononline", "onpagehide", "onpageshow",
    "onpaste", "onpause", "onplay", "onplaying", "onpointerdown", "onpointerenter",
    "onpointerleave", "onpointermove", "onpointerout", "onpointerover", "onpointerup",
    "onpopstate", "onprogress", "onratechange", "onreset", "onresize", "onscroll", "onscrollend",
    "onsearch", "onseeked", "onseeking", "onselect", "onselectionchange", "onselectstart",
    "onstalled", "onstorage", "onsubmit", "onsuspend", "ontimeupdate", "ontoggle",
    "ontouchcancel", "ontouchend", "ontouchmove", "ontouchstart", "ontransitionend", "onunload",
    "onvolumechange", "onwaiting", "onwheel"})

# URL attributes the browser navigates to (so a javascript: URL there runs), by element.
_NAVIGATING_URL_ATTRIBUTES: dict[str, frozenset[str]] = {
    "a": frozenset({"href", "xlink:href"}),
    "area": frozenset({"href"}),
    "iframe": frozenset({"src"}),
    "frame": frozenset({"src"}),
    "form": frozenset({"action"}),
    "button": frozenset({"formaction"}),
    "input": frozenset({"formaction"}),
}

# The named character references (terminated by ';') that decode to a character the
# script or URL scanners below look at. Every other named reference decodes to a
# character neither scanner reads, so it can be left as written.
_SCANNED_NAMED_REFERENCES = {
    "apos": "'", "quot": '"', "QUOT": '"', "bsol": "\\", "sol": "/", "ast": "*", "midast": "*",
    "grave": "`", "DiacriticalGrave": "`", "NewLine": "\n", "Tab": "\t", "colon": ":", "percnt": "%",
    "amp": "&", "AMP": "&"}

_TEXT, _TAG, _COMMENT, _RAW_TEXT = "TEXT", "TAG", "COMMENT", "RAW_TEXT"
_HEX = "0123456789abcdefABCDEF"


def _is_whitespace(c: str) -> bool:
    """java.lang.Character.isWhitespace: the tokenizer's notion of whitespace (no-break spaces are not)."""
    return c.isspace() and c not in "\x85\xa0  "


def _is_tag_name_char(c: str) -> bool:
    return c.isalnum() or c in "-:_"


def _is_ascii_alphanumeric(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9")


def _digit(c: str, radix: int) -> int:
    """The ASCII digit value of c in radix 10 or 16, else -1."""
    if radix == 16:
        return int(c, 16) if c in _HEX else -1
    return ord(c) - 48 if "0" <= c <= "9" else -1


def payload_context(template: str) -> str:
    return PAYLOAD_CONTEXTS.get(template, ECHO)


def render(template: str, canary: str) -> str:
    return template.replace(CANARY_SLOT, canary)


def classify(template: str, canary: str, body: Optional[str]) -> str:
    """CONFIRMED needs the full rendered payload -- breakout syntax and the unique
    canary together -- to survive raw at a position where it executes; any one such
    occurrence is enough. The plain echo payload never confirms. SUPPORTED: the canary
    came back, but no executable payload did. REJECTED: no canary at all."""
    if body is None or not canary:
        return REJECTED
    context = payload_context(template)
    if context != ECHO:
        rendered = render(template, canary)
        at = body.find(rendered)
        while at >= 0:
            if executes_at(context, body, at, len(rendered)):
                return CONFIRMED
            at = body.find(rendered, at + 1)
    return SUPPORTED if canary in body else REJECTED


def executes_at(context: str, body: str, at: int, length: int) -> bool:
    """True if a payload of the given context, `length` characters long and reflected
    raw at offset `at`, executes there. Nothing inside <template> content executes:
    the parser puts it in an inert fragment."""
    if context == HTML_TAG_BREAKOUT:
        # The payload is "><script>...: scanning through its own "> must leave the
        # parser in HTML text, so its <script> opens a script.
        s = _HtmlState.scan(body, at + 2)
        return s.mode == _TEXT and s.template_depth == 0
    if context == JS_SINGLE_QUOTED_STRING:
        s = _HtmlState.scan(body, at)
        if s.template_depth > 0:
            return False
        if s.mode == _RAW_TEXT and s.element == "script":
            return s.script_runs and _inside_single_quoted_js_string(body, s.raw_text_start, at)
        return _inside_single_quoted_string_of_attribute_script(s, body, at, length)
    if context == DOUBLE_QUOTED_ATTRIBUTE:
        s = _HtmlState.scan(body, at)
        return s.mode == _TAG and not s.closing_tag and s.attribute_quote == '"' and s.template_depth == 0
    return False


class _HtmlState:
    def __init__(self) -> None:
        self.mode = _TEXT
        self.element: Optional[str] = None   # tag being read (TAG) or raw-text element (RAW_TEXT)
        self.closing_tag = False
        self.attribute_quote = ""            # "", '"' or "'" while inside a quoted attribute value
        self.raw_text_start = -1
        self.attribute_name: Optional[str] = None  # lower-case name of the attribute whose value is being read
        self.value_start = -1                # offset where that value starts
        self.unquoted_value = False          # that value is unquoted (ends at whitespace or '>')
        self.template_depth = 0              # <template> elements open around this point: content is inert
        self.script_runs = False             # the RAW_TEXT element is a <script> of a type the browser runs
        self.expecting_value = False         # after "name =", before the value
        self.pending_name: Optional[str] = None  # last complete attribute name in this tag
        self.name_start = -1                 # start of the attribute name being read, else -1
        self.attributes: dict[str, str] = {}  # this tag's values as written, first wins

    def _enter_tag(self) -> None:
        self.mode = _TAG
        self.attribute_quote = ""
        self.attribute_name = None
        self.value_start = -1
        self.unquoted_value = False
        self.expecting_value = False
        self.pending_name = None
        self.name_start = -1
        self.attributes.clear()

    def _end_attribute_value(self, body: str, end: int) -> None:
        if self.attribute_name is not None and self.value_start >= 0:
            self.attributes.setdefault(self.attribute_name, body[self.value_start:end])
        self.attribute_quote = ""
        self.attribute_name = None
        self.value_start = -1
        self.unquoted_value = False
        self.pending_name = None

    def _end_name(self, body: str, at: int) -> None:
        if self.name_start >= 0:
            self.pending_name = body[self.name_start:at].lower()
        self.name_start = -1

    @classmethod
    def scan(cls, body: str, end: int) -> "_HtmlState":
        """The parser state just before offset `end`: one step per character run, by mode."""
        s = cls()
        i = 0
        while i < end:
            c = body[i]
            if s.mode == _TEXT:
                i = s._step_text(body, i, c)
            elif s.mode == _COMMENT:
                i = s._step_comment(body, i)
            elif s.mode == _TAG:
                i = s._step_tag(body, i, c)
            else:
                i = s._step_raw_text(body, i)
        return s

    def _step_text(self, body: str, i: int, c: str) -> int:
        """HTML text: a comment or a tag opens here, or the character is skipped."""
        n = len(body)
        if body.startswith("<!--", i):
            self.mode = _COMMENT
            return i + 4
        if c == "<" and i + 1 < n:
            j = i + 1
            closing = body[j] == "/"
            if closing:
                j += 1
            if j < n and body[j].isalpha():
                name_start = j
                while j < n and _is_tag_name_char(body[j]):
                    j += 1
                self._enter_tag()
                self.element = body[name_start:j].lower()
                self.closing_tag = closing
                return j
        return i + 1

    def _step_comment(self, body: str, i: int) -> int:
        if body.startswith("-->", i):
            self.mode = _TEXT
            return i + 3
        return i + 1

    def _step_tag(self, body: str, i: int, c: str) -> int:
        """Inside a tag: attribute values, names and '=' are read; '>' ends the tag."""
        if self.attribute_quote:
            if c == self.attribute_quote:
                self._end_attribute_value(body, i)
            return i + 1
        if self.unquoted_value:
            if _is_whitespace(c):
                self._end_attribute_value(body, i)
                return i + 1
            if c != ">":
                return i + 1
            self._end_attribute_value(body, i)  # '>' ends the value and the tag, below
        if c == ">":
            self._end_tag(body, i)
            return i + 1
        if self.expecting_value:
            if not _is_whitespace(c):
                self._start_value(c, i)
            return i + 1
        if c == "=" and (self.name_start >= 0 or self.pending_name is not None):
            self._end_name(body, i)
            self.expecting_value = True
        elif _is_whitespace(c) or c == "/":
            self._end_name(body, i)
        elif self.name_start < 0:
            self.name_start = i
            self.pending_name = None
        return i + 1

    def _end_tag(self, body: str, i: int) -> None:
        """The tag's '>' at `i`: <template> depth moves, and a raw-text element opens or HTML text resumes."""
        self._end_name(body, i)
        if self.element == "template":
            if not self.closing_tag:
                self.template_depth += 1
            elif self.template_depth > 0:
                self.template_depth -= 1
        if not self.closing_tag and self.element in _RAW_TEXT_ELEMENTS:
            self.mode = _RAW_TEXT
            self.raw_text_start = i + 1
            self.script_runs = self.element == "script" and runs_as_script(self.attributes)
        else:
            self.mode = _TEXT
            self.element = None

    def _start_value(self, c: str, i: int) -> None:
        """The first character `c` of an attribute value after "name =": quoted or unquoted."""
        self.expecting_value = False
        self.attribute_name = self.pending_name
        if c in "\"'":
            self.attribute_quote = c
            self.value_start = i + 1
        else:
            self.unquoted_value = True
            self.value_start = i

    def _step_raw_text(self, body: str, i: int) -> int:
        """Raw text: only the element's own end tag (never for <plaintext>) leaves it."""
        end_tag = "</" + (self.element or "")
        k = i + len(end_tag)
        if (self.element != "plaintext" and body[i:k].lower() == end_tag
                and (k >= len(body) or not _is_tag_name_char(body[k]))):
            self._enter_tag()
            self.closing_tag = True
            return k
        return i + 1

def runs_as_script(attributes: dict[str, str]) -> bool:
    """True if a <script> start tag with these attribute values (as written, by
    lower-case name) holds script the browser runs, as the HTML
    spec's "prepare the script element" decides: an empty or absent type, with no
    language or an empty one, is JavaScript; otherwise the type, else "text/" plus the
    language, with references decoded and ASCII whitespace trimmed, must be a
    JavaScript MIME type or "module", ignoring ASCII case. Any other type -- a
    template, JSON, an import map, a type with parameters -- is a data block."""
    type_ = attributes.get("type")
    language = attributes.get("language")
    if type_ is not None:
        if type_ == "":
            return True
        type_string = decode_character_references(type_)
    elif language:
        type_string = "text/" + decode_character_references(language)
    else:
        return True
    t = type_string.strip(" \t\n\f\r")
    t = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in t)
    return t in _JAVASCRIPT_MIME_TYPES or t == "module"


def _inside_single_quoted_string_of_attribute_script(s: _HtmlState, body: str, at: int, length: int) -> bool:
    """True if a payload `length` characters long, reflected raw at `at`, sits inside a
    single-quoted string of the script an attribute value holds: an event-handler
    value, or a javascript: URL in an attribute the browser navigates to. The value as the browser hands it to the script engine must
    leave a single-quoted string open at the payload, and the whole payload must lie
    inside that same value."""
    if s.mode != _TAG or s.closing_tag or s.attribute_name is None or s.value_start < 0:
        return False
    end = _HtmlState.scan(body, at + length)
    if end.mode != _TAG or end.attribute_name is None or end.value_start != s.value_start:
        return False
    value = decode_character_references(body[s.value_start:at])
    script: Optional[str]
    if s.attribute_name in _EVENT_HANDLER_ATTRIBUTES:
        script = value
    elif s.attribute_name in _NAVIGATING_URL_ATTRIBUTES.get(s.element or "", frozenset()):
        script = javascript_url_source(value)
    else:
        return False
    return script is not None and _inside_single_quoted_js_string(script, 0, len(script))


def decode_character_references(raw: str) -> str:
    """Decodes an attribute value's character references the way the HTML parser
    does, as far as the scanners here care: numeric references (with or without ';'),
    the named references in _SCANNED_NAMED_REFERENCES, and the legacy semicolon-less
    &quot and &amp, which an attribute value decodes unless '=' follows. Anything else
    is left as written."""
    out: list[str] = []
    n = len(raw)
    i = 0
    while i < n:
        c = raw[i]
        if c != "&":
            out.append(c)
            i += 1
            continue
        j = i + 1
        if j < n and raw[j] == "#":
            j += 1
            radix = 10
            if j < n and raw[j] in "xX":
                radix = 16
                j += 1
            digits = j
            value = 0
            while j < n and _digit(raw[j], radix) >= 0:
                value = min(value * radix + _digit(raw[j], radix), 0x110000)
                j += 1
            if j == digits:  # "&#" without digits is literal
                out.append("&")
                i += 1
                continue
            if j < n and raw[j] == ";":
                j += 1
            cp = value
            # NUL, out-of-range and surrogate references become U+FFFD; 0x80-0x9F map
            # to windows-1252 characters, none of them ASCII.
            if cp == 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF or 0x80 <= cp <= 0x9F:
                cp = 0xFFFD
            out.append(chr(cp))
            i = j
            continue
        while j < n and _is_ascii_alphanumeric(raw[j]):
            j += 1
        name = raw[i + 1:j]
        if j < n and raw[j] == ";" and name in _SCANNED_NAMED_REFERENCES:
            out.append(_SCANNED_NAMED_REFERENCES[name])
            i = j + 1
            continue
        if name in ("quot", "QUOT", "amp", "AMP") and (j >= n or raw[j] != "="):
            out.append(_SCANNED_NAMED_REFERENCES[name])
            i = j
            continue
        out.append("&")
        i += 1
    return "".join(out)


def javascript_url_source(value: Optional[str]) -> Optional[str]:
    """The script a javascript: URL runs, or None if the value is not one: leading
    control characters and spaces stripped, tabs and newlines removed (as the URL
    parser does), the scheme matched case-insensitively and the rest percent-decoded."""
    if value is None:
        return None
    start = 0
    while start < len(value) and value[start] <= " ":
        start += 1
    url = "".join(c for c in value[start:] if c not in "\t\n\r")
    scheme = "javascript:"
    if url[:len(scheme)].lower() != scheme:
        return None
    rest = url[len(scheme):]
    out: list[str] = []
    i = 0
    while i < len(rest):
        c = rest[i]
        if c == "%" and i + 2 < len(rest) and rest[i + 1] in _HEX and rest[i + 2] in _HEX:
            b = int(rest[i + 1:i + 3], 16)
            out.append(chr(b) if b < 0x80 else "�")  # a byte >= 0x80 belongs to a non-ASCII character
            i += 3
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _inside_single_quoted_js_string(body: str, start: int, at: int) -> bool:
    """True if offset `at` of a script block that starts at `start` lies inside a
    single-quoted string literal, with the character at `at` not escaped -- so a quote
    there ends the string. Tracks strings, template literals and comments; regex
    literals are not modelled."""
    quote = ""  # "" = code, otherwise the open string's quote
    escaped = False
    line_comment = block_comment = False
    i = start
    while i < at:
        c = body[i]
        if line_comment:
            if c in "\n\r":
                line_comment = False
        elif block_comment:
            if c == "*" and i + 1 < at and body[i + 1] == "/":
                block_comment = False
                i += 1
        elif quote:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == quote:
                quote = ""
            elif c in "\n\r" and quote != "`":
                quote = ""  # unterminated string literal
        elif c == "/" and i + 1 < at and body[i + 1] == "/":
            line_comment = True
            i += 1
        elif c == "/" and i + 1 < at and body[i + 1] == "*":
            block_comment = True
            i += 1
        elif c in "'\"`":
            quote = c
        i += 1
    return quote == "'" and not escaped
