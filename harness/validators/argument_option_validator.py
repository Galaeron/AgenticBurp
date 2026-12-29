"""Does a value become an option of a program (CWE-88)? validators.argument_option, off.

Asked only of an input the run has evidence for: a finding of this or the command class names
it, or its name and the captured answer both fit one kind of program (a converter, an
archiver, a fetch, a version-control or a lookup tool).

  text   the option that makes the program print its own version or usage, matched against
         that program's known text (PROGRAMS). Beside it the same letters without the dash,
         which must not show it, and an option no program has, which must draw that program's
         own error for it.
  call   for a fetch tool only: `--url` with an address of our own listener. Beside it the
         same letters without the dashes: a page that fetches any address it finds in a text
         calls that one too.

No option here writes, reads or names a file, runs a program or loads a configuration. What
confirms is repeated against its controls in a random order. A shell reads options as well:
the same option with an unset variable or a caret in the middle works only there, and the
input is then a lead for `command_injection`, not this class.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness.categories import finding_class
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import class_key
from .command_injection_validator import CommandInjectionValidator
from .injection_targets import current_value, _name_words
from .request_inputs import leaf_name
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe, ValueProbeValidator, texts, word

CONVERT, ARCHIVE, FETCH, VERSIONS, LOOKUP = "converter", "archiver", "fetch tool", "version-control tool", "lookup tool"
# kind -> the options asked. Version or usage only.
ASKS = {CONVERT: ("-version", "--version"), ARCHIVE: ("--version", "-v"), FETCH: ("--version", "-V"),
        VERSIONS: ("--version", "-h"), LOOKUP: ("--version", "-V", "-v", "-version")}
_ANY = ("--version", "-version", "-V", "-v", "-h")      # an input a finding names, of no known kind


@dataclass(frozen=True)
class Program:
    name: str
    kind: str
    asks: frozenset[str]
    shown: re.Pattern[str]      # its version or usage text
    unknown: str                # its error for an option it does not have ({o}: that option's letters)
    dash: str = "--"            # one dash only where options are whole words: elsewhere it starts a row of letters

    def made_up(self) -> str:
        """An option no program has."""
        return self.dash + word()

    def says(self, out: Any) -> bool:
        return any(self.shown.search(text) for text in texts(out.body))

    def refuses(self, option: str, out: Any) -> bool:
        error = re.compile(self.unknown.replace("{o}", re.escape(option.lstrip("-"))))
        return any(error.search(text) for text in texts(out.body))


def _p(name: str, kind: str, asks: str, shown: str, unknown: str = "", dash: str = "--") -> Program:
    getopt = rf"\b{name}: unrecognized option:? ?['\"`\u2018]?-{{0,2}}{{o}}\b"
    return Program(name, kind, frozenset(asks.split()), re.compile(shown), unknown or getopt, dash)


# ffmpeg writes its banner (then indented) on every run, and convert its version above its usage:
# only the text of the version option itself counts.
PROGRAMS = (
    _p("curl", FETCH, "--version -V", r"\bcurl \d+\.\d+\S* \([^)\n]+\) libcurl/", r"\bcurl: option --{o}: is unknown"),
    _p("wget", FETCH, "--version -V", r"\bGNU Wget \d+\.\d+"),
    _p("aria2c", FETCH, "--version", r"\baria2 version \d+\.\d+"),
    _p("tar", ARCHIVE, "--version", r"\btar \(GNU tar\) \d+\.\d+"),
    _p("bsdtar", ARCHIVE, "--version", r"\bbsdtar \d+\.\d+\S* - libarchive", r"\bbsdtar: Option --{o} is not supported"),
    _p("zip", ARCHIVE, "-v", r"\bThis is Zip \d+\.\d+", r"\(long option '{o}' not supported\)"),
    _p("ImageMagick", CONVERT, "-version", r"\bVersion: ImageMagick \d+\.\d+(?![\s\S]*\bUsage: )",
       r"\b(?:convert|magick|identify|mogrify)[\w.-]*: unrecognized option [`'\"]-{o}'", "-"),
    _p("ffmpeg", CONVERT, "-version --version", r"\bff(?:mpeg|probe) version \S+ Copyright[^\n]*\nbuilt with ",
       r"\bUnrecognized option '-{0,2}{o}'\.\s+Error splitting the argument list"),
    _p("pandoc", CONVERT, "--version", r"\bpandoc(?:\.exe)? \d+\.\d+", r"\bUnknown option --{o}\.\s+Try pandoc(?:\.exe)? --help"),
    _p("wkhtmltopdf", CONVERT, "--version", r"\bwkhtmltopdf \d+\.\d+", r"\bUnknown long argument --{o}\b"),
    _p("git", VERSIONS, "--version -h", r"\bgit version \d+\.\d+|\busage: git [a-z-]+ ",
       r"\bfatal: unrecognized argument: --{o}\b|\berror: (?:unknown option `-{0,2}{o}'|invalid option: --{o}\b)|\bunknown option: --{o}\s+usage: git "),
    _p("svn", VERSIONS, "--version", r"\bsvn, version \d+\.\d+", r"\bsvn: invalid option: --{o}\b"),
    _p("hg", VERSIONS, "--version", r"\bMercurial Distributed SCM \(version", r"\bhg(?: \w+)?: option --{o} not recognized"),
    _p("whois", LOOKUP, "--version", r"\bVersion \d+\.\d+\.\d+\.?\s+Report bugs to"),
    _p("nmap", LOOKUP, "--version -V", r"\bNmap version \d+\.\d+"),
    _p("ping", LOOKUP, "-V", r"\bping from iputils|\bping utility, iputils-|\bping \(GNU inetutils\)",
       r"\bping: (?:invalid option -- '-'|unrecognized option '--{o}')"),
    _p("dig", LOOKUP, "-v", r"\bDiG \d+\.\d+\.\d+\S*\s*(?:$|[\n<])", r"\bInvalid option: -{0,2}{o}\s+Usage: +dig "),
    _p("nslookup", LOOKUP, "-version", r"\bnslookup \d+\.\d+", r"\*\*\* Invalid option: -{0,2}{o}\b"),
    _p("traceroute", LOOKUP, "--version -V", r"\bModern traceroute for Linux, version", r"\bBad option `--{o}' \(argc \d+\)"),
)

# kind -> (words of an input's name, what the captured answer looks like).
_FITS = {
    CONVERT: ("file filename format input output image video audio convert source src density size quality page font",
              re.compile(r"ImageMagick|\bff(?:mpeg|probe)\b|\bpandoc\b|wkhtmlto|\bconvert(?:ed|ing)?\b", re.I)),
    ARCHIVE: ("file filename name archive zip tar path folder dir backup",
              re.compile(r"^(?:tar|zip|unzip): |\badding: |\binflating: |\bArchive: |^[d-][rwx-]{9} ", re.M)),
    FETCH: ("url uri link href address source src feed host site page target image",
            re.compile(r"\bHTTP/[12](?:\.[01])? \d{3}|% Total\b|\bsaved \[|\bConnecting to |^(?:curl|wget): ", re.M)),
    VERSIONS: ("branch ref rev revision commit tag repo repository from to since sha",
               re.compile(r"\b[0-9a-f]{40}\b|^commit [0-9a-f]{7,}|^diff --git |^Author: |\brefs/(?:heads|tags)/"
                          r"|^(?:fatal|error): |^r\d+ \| ", re.M)),
    LOOKUP: ("host hostname domain ip address addr target server query name",
             re.compile(r"\bNon-authoritative answer|\bANSWER SECTION|\bbytes from |^PING |\btraceroute to "
                        r"|\bRegistrar:|\bhas address |^Address: |\bNmap scan report", re.M)),
}
_MADE = {CONVERT: re.compile(r"^(?:image|audio|video)/|^application/pdf", re.I),
         ARCHIVE: re.compile(r"^application/(?:zip|gzip|x-tar|x-gzip|x-7z)", re.I)}


def kinds_of(exchange: HttpExchange, loc: str, param: str) -> tuple[str, ...]:
    """The kinds of program that both the input's name and the captured answer fit."""
    words = set(_name_words(leaf_name(param)))
    media = next((v for k, v in (exchange.response_headers or {}).items() if k.lower() == "content-type"), "")
    out = []
    for kind, (names, answer) in _FITS.items():
        if not words & set(names.split()):
            continue
        made = _MADE.get(kind)
        if any(answer.search(text) for text in texts(exchange.response_body)) or (made and made.search(media or "")):
            out.append(kind)
    return tuple(out)


def _of_the_command_class(finding: Finding) -> bool:
    label = finding.vulnerability_class or ""
    return finding_class(label) == "command_injection" or class_key(label) in {
        class_key(c) for c in CommandInjectionValidator.finding_classes}


def named_by(finding: Finding | None, param: str) -> bool:
    """A finding of this or the command class that names the input. A dispatch that goes
    through every parameter names each of them and is no evidence."""
    return (finding is not None and not getattr(finding, "parameter_only", False)
            and (finding.parameter_name or "").strip() in (param, leaf_name(param))
            and (_of_the_command_class(finding)
                 or finding_class(finding.vulnerability_class or "") == "argument_injection"))


class ArgumentOptionValidator(ValueProbeValidator):
    name = "argument_option"
    mechanism_class = "argument_injection"
    finding_classes = {"argument_injection", "argument injection", "option injection", "option_injection",
                       "command argument injection", "parameter injection into a program"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.OUT_OF_BAND})
    TITLE = "Program option injection"

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) or _of_the_command_class(finding)

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        return [(loc, param) for loc, param in super().candidates(exchange, finding)
                if named_by(finding, param) or kinds_of(exchange, loc, param)]

    async def examine(self, probe: Probe) -> Case:
        kinds = kinds_of(probe.exchange, probe.loc, probe.param)
        asks = tuple(dict.fromkeys(a for kind in kinds for a in ASKS[kind])) or _ANY
        known = [p for p in PROGRAMS if not kinds or p.kind in kinds]
        first: Case | None = None
        for ask in asks:
            out = await probe.ask(ask)
            program = next((p for p in known if ask in p.asks and p.says(out)), None)
            if program is not None:
                first = await self._text(probe, program, ask, out)
                break
        if first is not None and first.kind != NEGATIVE:
            return first
        if FETCH in kinds or _is_address(probe):
            call = await self._call(probe)
            if call is not None:
                return call
        return first or Case(NEGATIVE, f"no program answered {', '.join(asks)}")

    # -- the program's own text ----------------------------------------------------
    async def _text(self, probe: Probe, program: Program, ask: str, out: Any) -> Case:
        what = f"{ask!r} gave the version or usage text of {program.name}"
        if _comes_back(ask, out):
            return Case(LEAD, f"{what}, but the option came back as text too")
        bare = await probe.ask(ask.lstrip("-"))
        if program.says(bare):
            return Case(NEGATIVE, f"the text of {program.name} also came for {ask.lstrip('-')!r}, which is no option")
        option = program.made_up()
        refused = await probe.ask(option)
        if not program.refuses(option, refused):
            return Case(LEAD, f"{what}, but {option!r}, which no program has, did not draw that program's error")
        for spelled in _in_a_shell(ask):
            if program.says(await probe.ask(spelled)):
                return _shell(spelled)

        def attack() -> tuple[str, Callable[[Any], bool]]:
            return ask, lambda answer: program.says(answer) and not _comes_back(ask, answer)

        def without() -> tuple[str, Callable[[Any], bool]]:
            return ask.lstrip("-"), lambda answer: not program.says(answer)

        def made_up() -> tuple[str, Callable[[Any], bool]]:
            new = program.made_up()
            return new, lambda answer: program.refuses(new, answer)
        if not await probe.proves(attack, without, made_up):
            return Case(NEGATIVE, f"{what}, but not every time: the page answers by turns or by chance")
        return Case(CONFIRMED, f"the value reaches {program.name} as an option ({what})",
                    f"The same letters without the dash did not show that text, and {option!r}, an option no program has, "
                    f"drew {program.name}'s own error for it. {probe.repeats} requests a side in a random order all "
                    f"agreed. Only version text was asked for.", out, (bare, refused))

    # -- a request to our listener ---------------------------------------------------
    async def _call(self, probe: Probe) -> Case | None:
        """None when no address of ours was called."""
        async def neighbour(listener: Any) -> Case | None:
            for spelled in _in_a_shell("--url="):
                if (await probe.called(listener, spelled.__add__))[0]:
                    return _shell(spelled + "<address>")
            return None
        return await self.by_call(
            probe, lambda url: f"--url={url}", lambda url: f"url={url}", "--url=http",
            "the value reaches a fetch tool as an option (--url with an address of our listener was called)",
            neighbour)


def _is_address(probe: Probe) -> bool:
    """The captured value of an input a finding names is a web address: a fetch tool's."""
    value = urlsplit(current_value(probe.exchange, probe.loc, probe.param).strip())
    return named_by(probe.finding, probe.param) and value.scheme in ("http", "https") and bool(value.netloc)


def _comes_back(option: str, out: Any) -> bool:
    return any(re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", text) for text in texts(out.body))


def _in_a_shell(option: str) -> tuple[str, str]:
    """`option` as only a shell reads it: an unset variable (POSIX) or a caret (cmd) before
    its second letter. Both are characters like any other to a program started directly."""
    dashes = len(option) - len(option.lstrip("-"))
    head, tail = (option[:dashes + 1], option[dashes + 1:]) if len(option) > dashes + 1 else (option[:dashes],
                                                                                              option[dashes:])
    return f"{head}${{{word()}}}{tail}", f"{head}^{tail}"


def _shell(spelled: str) -> Case:
    return Case(LEAD, f"{spelled!r} works as well, so a shell reads the value: this is command injection "
                      "(command_injection), not only an option")
