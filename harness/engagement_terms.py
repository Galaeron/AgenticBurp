"""Engagement terms: what the operator agreed the harness may do, enforced in code.

The `engagement_terms:` config section (set in config.local.yaml; config.yaml ships
none, and every key defaults to "no constraint") holds:

  start / end           the engagement window. A date (2026-12-21) or an ISO date-time
                        (2026-12-21T09:00:00+01:00). A bare `end` date includes that
                        whole day; a date or a date-time without an offset is read in
                        `timezone`.
  daily_hours           an optional "HH:MM-HH:MM" window inside each day (in
                        `timezone`); "22:00-06:00" wraps midnight.
  timezone              "UTC" (the default) or a fixed offset such as "+01:00".
  excluded_hosts        hosts never sent to, inside scope or not: exact names, IPs,
                        `*.example.com` wildcards or CIDR networks.
  forbidden_tool_categories
                        external tool categories that may not run (TOOL_CATEGORIES).
  max_phase             the furthest phase allowed (PHASES): "recon" sends nothing to
                        the target, "scanning" allows read-only sends and scanning
                        tools, "exploitation" (or unset) allows everything the rest
                        of the policy allows.
  internal_addresses    addresses inside the target's network that validators.ssrf.internal_services may ask
                        for through the target; empty: its own loopback only
  one_session_per_account
                        true where the application promises one session an account; it
                        makes a second working session a finding (parallel_sessions).
  password_accounts     the accounts validators.password_checks may try passwords for, each as
                        {login: "https://host/login", account: "name"}, one entry for an
                        account and host, with `email` where the account has one too: both
                        names share its five tries. No entry: it sends nothing. It loosens nothing
                        else. sqlmap, ffuf, the unsafe agent's shell and writes of the
                        harness's browser are kept from these addresses; to_mapping holds
                        the addresses alone (listed_logins), and no name is passed on.
  key_issuers           the issuers validators.leaked_key may ask whether a found key works
                        (KEY_ISSUERS); empty: none is asked.
  outside_services      the services outside_names may ask about the target's names
                        (OUTSIDE_SERVICES), which then know who is tested; empty: none.
  audit_targets         what validators.setting_audit may ask with an account of the client's, each
                        as kind:name: aws:<account number>, azure:<subscription>, entra:<tenant>,
                        gcp:<project>, kubernetes:https://<host>:<port>, docker:<path of a socket>,
                        network:<range>; empty: nothing is asked.
  target / operator     who agreed to what; recorded, not enforced here.

The terms are parsed strictly (`from_section` raises TermsError naming each problem;
config_schema.validate_config reports them, so the server refuses to start on a bad
block). Enforcement:

  - sends: TargetRequestPolicy.denial_reason calls `send_denial(url)` on every hop of
    every transport send and in SafetyGate.authorize; the gate calls
    `mutating_denial()` for a mutating send;
  - tools: tool_runner.run_process calls `tool_denial(...)` before it launches.

Every refusal is logged (logger harness.engagement_terms) and counted (`refusals`).
With no constraint set (`active` is False) every check returns "" at once, so a run
without terms behaves exactly as before.
"""
from __future__ import annotations

import collections
import contextvars
import datetime as _dt
import ipaddress
import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

from harness import scope_lock

log = logging.getLogger("harness.engagement_terms")

# The phases, in order. A send is "scanning" when it is read-only and
# "exploitation" when it mutates; a tool declares its own phase.
PHASES: tuple[str, ...] = ("recon", "scanning", "exploitation")
# External tool categories tool_runner launches (ffuf_runner, validators/sqlmap, outside_tools).
TOOL_CATEGORIES: frozenset[str] = frozenset({"content_discovery", "sql_injection",
                                             "vulnerability_scan", "tls_scan", "xss_scan",
                                             "command_injection_scan", "setting_audit"})

KEY_ISSUERS: frozenset[str] = frozenset({"github", "gitlab", "slack", "stripe", "aws"})
OUTSIDE_SERVICES: frozenset[str] = frozenset({"certificate_logs", "dns", "web_archive", "github_search", "breaches"})

_GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_AUDIT_TARGETS = {"aws": re.compile(r"\d{12}\Z"), "azure": re.compile(_GUID + r"\Z"), "entra": re.compile(_GUID + r"\Z"),
                  "gcp": re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z"), "docker": re.compile(r"/[\w./-]{1,200}\Z")}
MAX_NETWORK_ADDRESSES = 65536

_OFFSET = re.compile(r"([+-])(\d{2}):(\d{2})\Z")
_HOURS = re.compile(r"(\d{2}):(\d{2})-(\d{2}):(\d{2})\Z")
_MAX_REFUSALS = 200


class TermsError(ValueError):
    """The engagement_terms section cannot be used; `problems` lists each one."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


def _timezone(value: Any, problems: list[str]) -> _dt.tzinfo:
    if value is None or value == "UTC":
        return _dt.timezone.utc
    match = _OFFSET.fullmatch(value) if isinstance(value, str) else None
    if match is None or int(match.group(2)) > 23 or int(match.group(3)) > 59:
        problems.append(f"engagement_terms.timezone must be \"UTC\" or an offset like "
                        f"\"+01:00\", got {value!r}")
        return _dt.timezone.utc
    sign = 1 if match.group(1) == "+" else -1
    return _dt.timezone(sign * _dt.timedelta(hours=int(match.group(2)),
                                             minutes=int(match.group(3))))


def _instant(name: str, value: Any, tz: _dt.tzinfo, *, end: bool,
             problems: list[str]) -> _dt.datetime | None:
    """`value` as an aware datetime; a bare end date means the end of that day."""
    if value is None:
        return None
    parsed: _dt.date | None = None
    if isinstance(value, (_dt.date, _dt.datetime)):
        parsed = value
    elif isinstance(value, str) and value.strip() == value and value:
        try:
            parsed = (_dt.datetime.fromisoformat(value) if "T" in value or " " in value
                      else _dt.date.fromisoformat(value))
        except ValueError:
            parsed = None
    if parsed is None:
        problems.append(f"engagement_terms.{name} must be a date (2026-12-21) or an ISO "
                        f"date-time, got {value!r}")
        return None
    if isinstance(parsed, _dt.datetime):
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=tz)
    day = _dt.datetime(parsed.year, parsed.month, parsed.day, tzinfo=tz)
    return day + _dt.timedelta(days=1) if end else day


def _hours(value: Any, problems: list[str]) -> tuple[int, int] | None:
    """daily_hours as (start minute, end minute) of the day."""
    if value is None:
        return None
    match = _HOURS.fullmatch(value) if isinstance(value, str) else None
    if match is not None:
        h1, m1, h2, m2 = (int(g) for g in match.groups())
        if h1 <= 23 and h2 <= 24 and m1 <= 59 and m2 <= 59 and (h2 < 24 or m2 == 0):
            start, stop = h1 * 60 + m1, h2 * 60 + m2
            if start != stop:
                return start, stop
    problems.append(f"engagement_terms.daily_hours must be \"HH:MM-HH:MM\" with two "
                    f"different times, got {value!r}")
    return None


def _str_list(name: str, value: Any, problems: list[str]) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
        problems.append(f"engagement_terms.{name} must be a list of strings, got {value!r}")
        return ()
    return tuple(value)


def audit_target(entry: str) -> tuple[str, str] | None:
    """(kind, name) of one audit_targets entry, or None when it names nothing that can be asked."""
    kind, _, name = entry.partition(":")
    if kind in _AUDIT_TARGETS:
        name = name if kind == "docker" else name.lower()
        return (kind, name) if _AUDIT_TARGETS[kind].match(name) else None
    if kind == "kubernetes":
        parsed = scope_lock.parse_scope_url(name)
        if parsed is None or parsed.scheme != "https" or urlsplit(name).path.strip("/") or "?" in name or "#" in name \
                or scope_lock.is_protected_host(parsed.host):
            return None
        return kind, f"https://{f'[{parsed.host}]' if ':' in parsed.host else parsed.host}:{parsed.port}"
    if kind == "network":
        try:
            network = ipaddress.ip_network(name)
        except ValueError:
            return None
        usable = network.num_addresses <= MAX_NETWORK_ADDRESSES and not (network.is_multicast or network.is_link_local)
        return (kind, str(network)) if usable else None
    return None


def _optional_str(name: str, value: Any, problems: list[str]) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        problems.append(f"engagement_terms.{name} must be a string, got {value!r}")
        return ""
    return value


def _password_accounts(value: Any, problems: list[str]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """password_accounts as (login address, names; the first is the one that signs in); an account of a host is listed once."""
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        problems.append("engagement_terms.password_accounts must be a list of {login, account, email (optional)}")
        return ()
    out: list[tuple[str, tuple[str, ...]]] = []
    seen: set[tuple[str, str]] = set()
    for number, entry in enumerate(value, 1):
        where = f"engagement_terms.password_accounts entry {number}"
        if not isinstance(entry, dict) or not {"login", "account"} <= set(entry) <= {"login", "account", "email"} \
                or not all(isinstance(v, str) and v.strip() for v in entry.values()):
            problems.append(f"{where} must have exactly a login (an address) and an account (a name), and may have an email")
            continue
        try:
            parts = urlsplit(entry["login"])
            host, _port = scope_lock.login_host((parts.hostname or "").lower()), parts.port
        except ValueError:
            host = ""
        if scope_lock.parse_scope_url(entry["login"]) is None or not host or parts.scheme not in ("http", "https") or parts.username is not None or parts.query or parts.fragment:
            problems.append(f"{where}: login must be an http(s) address without a user name, query or fragment")
            continue
        names = {entry[k].strip().casefold(): entry[k].strip() for k in ("email", "account") if k in entry}
        keys = {(host, name) for name in names}
        if keys & seen:
            problems.append(f"{where} names an account of this host a second time")
        seen |= keys
        account = entry["account"].strip()
        out.append((entry["login"], (account, *(n for n in names.values() if n.casefold() != account.casefold()))))
    return tuple(out)


def _listed_logins(value: Any, problems: list[str]) -> tuple[tuple[str, str], ...]:
    """listed_logins as `to_mapping` writes it: the addresses of password_accounts, without a name."""
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and scope_lock.parse_scope_url(v) for v in value):
        problems.append("engagement_terms.listed_logins must be a list of http(s) addresses")
        return ()
    return tuple(dict.fromkeys(map(scope_lock.login_address, value)))


class _Refusals:
    """A bounded, thread-safe log of refusals, shared by every terms object."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: collections.deque = collections.deque(maxlen=_MAX_REFUSALS)
        self.count = 0

    def record(self, kind: str, subject: str, reason: str) -> None:
        with self._lock:
            self.count += 1
            self._items.append({"at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                                "kind": kind, "subject": subject[:200], "reason": reason})
        log.warning("[engagement_terms] refused %s %s: %s", kind, subject[:120], reason)

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(item) for item in self._items]


refusals = _Refusals()


_INTERNAL_ADDRESS = re.compile(r"(?=[a-z0-9.-]{1,253}\Z)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\Z", re.I)


@dataclass(frozen=True)
class EngagementTerms:
    """The parsed engagement terms. The default instance constrains nothing."""
    start: _dt.datetime | None = None
    end: _dt.datetime | None = None
    daily_hours: tuple[int, int] | None = None
    timezone: _dt.tzinfo = _dt.timezone.utc
    excluded_hosts: tuple[str, ...] = ()
    forbidden_tool_categories: frozenset[str] = frozenset()
    max_phase: str = ""
    target: str = ""
    operator: str = ""
    one_session_per_account: bool = False       # a rule of the application, no constraint on the harness
    password_accounts: tuple[tuple[str, tuple[str, ...]], ...] = field(default=(), repr=False)    # (login address, its names)

    listed_logins: tuple[tuple[str, str], ...] = field(default=(), repr=False)      # their addresses alone (scope_lock.login_address)

    # Inside addresses of the target's own network that validators.ssrf.internal_services may ask for (reach_addresses.py).
    internal_addresses: tuple[str, ...] = ()

    # Outsiders that may be asked: about a found key, about the target's names. They constrain no send.
    key_issuers: tuple[str, ...] = ()
    outside_services: tuple[str, ...] = ()
    # What the setting audits may ask with an account of the client's: (kind, name). It constrains no send.
    audit_targets: tuple[tuple[str, str], ...] = ()

    @property
    def active(self) -> bool:
        """True when any term constrains what the harness may do."""
        return bool(self.start or self.end or self.daily_hours or self.excluded_hosts
                    or self.forbidden_tool_categories or self.max_phase)

    # -- construction ---------------------------------------------------------

    @classmethod
    def from_mapping(cls, values: dict | None) -> "EngagementTerms":
        """Parse a plain engagement_terms mapping; TermsError on any problem."""
        values = dict(values or {})
        problems: list[str] = []
        known = {"start", "end", "daily_hours", "timezone", "excluded_hosts",
                 "forbidden_tool_categories", "max_phase", "target", "operator",
                 "one_session_per_account", "password_accounts", "listed_logins", "internal_addresses",
                 "key_issuers", "outside_services", "audit_targets"}
        for key in sorted(set(values) - known):
            problems.append(f"engagement_terms.{key}: unknown key")
        tz = _timezone(values.get("timezone"), problems)
        start = _instant("start", values.get("start"), tz, end=False, problems=problems)
        end = _instant("end", values.get("end"), tz, end=True, problems=problems)
        if start and end and end <= start:
            problems.append("engagement_terms.end must be after engagement_terms.start")
        hours = _hours(values.get("daily_hours"), problems)
        excluded = _str_list("excluded_hosts", values.get("excluded_hosts"), problems)
        for entry in excluded:
            if scope_lock.parse_scope_entry(entry, extended=True) is None:
                problems.append(f"engagement_terms.excluded_hosts entry {entry!r} is not a "
                                "host, IP, *.wildcard or CIDR network")
        internal = _str_list("internal_addresses", values.get("internal_addresses"), problems)
        for entry in internal:
            if not _INTERNAL_ADDRESS.match(entry):
                problems.append(f"engagement_terms.internal_addresses entry {entry!r} is not one host name or IPv4 address "
                                "(no port, wildcard or network)")
        outsiders = {}
        for name, known_names in (("key_issuers", KEY_ISSUERS), ("outside_services", OUTSIDE_SERVICES)):
            outsiders[name] = _str_list(name, values.get(name), problems)
            problems.extend(f"engagement_terms.{name} entry {entry!r} is not one of {sorted(known_names)}"
                            for entry in outsiders[name] if entry not in known_names)
        audits = []
        for entry in _str_list("audit_targets", values.get("audit_targets"), problems):
            if (named := audit_target(entry)) is None:
                problems.append(f"engagement_terms.audit_targets entry {entry!r} is not kind:name (aws, azure, entra, gcp, "
                                "kubernetes, docker or network; a network of at most 65536 addresses)")
            else:
                audits.append(named)
        forbidden = _str_list("forbidden_tool_categories",
                              values.get("forbidden_tool_categories"), problems)
        for category in forbidden:
            if category not in TOOL_CATEGORIES:
                problems.append(f"engagement_terms.forbidden_tool_categories entry "
                                f"{category!r} is not one of {sorted(TOOL_CATEGORIES)}")
        max_phase = _optional_str("max_phase", values.get("max_phase"), problems)
        if max_phase and max_phase not in PHASES:
            problems.append(f"engagement_terms.max_phase {max_phase!r} is not one of "
                            f"{list(PHASES)}")
        target = _optional_str("target", values.get("target"), problems)
        operator = _optional_str("operator", values.get("operator"), problems)
        one_session = values.get("one_session_per_account", False)
        if not isinstance(one_session, bool):
            problems.append(f"engagement_terms.one_session_per_account must be true or false, got {one_session!r}")
        accounts = _password_accounts(values.get("password_accounts"), problems)
        logins = _listed_logins([*(login for login, _names in accounts), *(values.get("listed_logins") or ())]
                                if isinstance(values.get("listed_logins"), (list, tuple, type(None))) else "", problems)
        if problems:
            raise TermsError(problems)
        return cls(start=start, end=end, daily_hours=hours, timezone=tz,
                   excluded_hosts=excluded, forbidden_tool_categories=frozenset(forbidden),
                   max_phase=max_phase, target=target, operator=operator,
                   one_session_per_account=one_session, password_accounts=accounts, listed_logins=logins,
                   internal_addresses=internal, audit_targets=tuple(dict.fromkeys(audits)), **outsiders)

    @classmethod
    def from_section(cls, section: Any) -> "EngagementTerms":
        """From the typed engagement_terms section (or a mapping, or None)."""
        if section is None or isinstance(section, dict):
            return cls.from_mapping(section)
        dump = section.model_dump() if hasattr(section, "model_dump") else dict(section)
        return cls.from_mapping({k: v for k, v in dump.items() if v is not None})

    @classmethod
    def from_config(cls, config: Any = None) -> "EngagementTerms":
        """From typed settings, a LoadedConfig or a config dict (merged over
        config.yaml's values and parsed strictly)."""
        from harness import config_model
        return cls.from_section(config_model.section_of(config, "engagement_terms"))

    # -- checks ---------------------------------------------------------------

    def window_denial(self, now: _dt.datetime | None = None) -> str:
        """Why nothing may be done at `now` (default: the current time), or ""."""
        if not (self.start or self.end or self.daily_hours):
            return ""
        now = now or _dt.datetime.now(_dt.timezone.utc)
        if self.start and now < self.start:
            return f"engagement window has not started (starts {self.start.isoformat()})"
        if self.end and now >= self.end:
            return f"engagement window has ended (ended {self.end.isoformat()})"
        if self.daily_hours:
            local = now.astimezone(self.timezone)
            minute = local.hour * 60 + local.minute
            first, last = self.daily_hours
            inside = first <= minute < last if first < last else (minute >= first or minute < last)
            if not inside:
                return (f"outside the engagement's daily hours "
                        f"({first // 60:02d}:{first % 60:02d}-{last // 60:02d}:{last % 60:02d})")
        return ""

    def seconds_left(self, now: _dt.datetime | None = None) -> int | None:
        """Whole seconds until the window or the day's hours close; None when neither is
        set, 0 when they are closed at `now`."""
        if not (self.end or self.daily_hours):
            return None
        now = now or _dt.datetime.now(_dt.timezone.utc)
        if self.window_denial(now):
            return 0
        closes = [self.end] if self.end else []
        if self.daily_hours:
            local = now.astimezone(self.timezone)
            close = (local.replace(hour=0, minute=0, second=0, microsecond=0)
                     + _dt.timedelta(minutes=self.daily_hours[1]))
            closes.append(close if close > local else close + _dt.timedelta(days=1))
        return int((min(closes) - now).total_seconds())

    def host_denial(self, url: str) -> str:
        if self.excluded_hosts and scope_lock.scope_matches(url, self.excluded_hosts,
                                                            extended=True):
            return f"host {scope_lock.host_of(url)!r} is excluded by the engagement terms"
        return ""

    def _phase_denial(self, phase: str) -> str:
        if self.max_phase and PHASES.index(phase) > PHASES.index(self.max_phase):
            return (f"phase {phase!r} is beyond the engagement's max_phase "
                    f"{self.max_phase!r}")
        return ""

    def listed_login_denial(self, url: str) -> str:
        """Why a sender that cannot tell which account it signs in to may not use `url`, or ""."""
        if self.listed_logins and scope_lock.login_address(url) in self.listed_logins:
            return "not tested: the password check alone may use a login of engagement_terms.password_accounts"
        return ""

    def target_denial(self, url: str) -> str:
        """Why no request may be sent to `url` at any time, or "". Not logged."""
        reason = self.host_denial(url)
        if not reason and self._phase_denial("scanning"):
            reason = "engagement max_phase 'recon' allows no target sends"
        return reason

    def send_denial(self, url: str, *, now: _dt.datetime | None = None) -> str:
        """Why no request may be sent to `url` now, or "". Logged when refused."""
        if not self.active:
            return ""
        reason = self.window_denial(now) or self.target_denial(url)
        if reason:
            refusals.record("send", url, reason)
            return "Refused by engagement terms: " + reason
        return ""

    def mutating_denial(self, url: str = "") -> str:
        """Why a mutating send is refused by max_phase, or ""."""
        if not self.max_phase:
            return ""
        reason = self._phase_denial("exploitation")
        if reason:
            refusals.record("mutating send", url, reason)
            return "Refused by engagement terms: " + reason
        return ""

    def tool_denial(self, *, category: str = "", phase: str = "scanning",
                    target_url: str = "", now: _dt.datetime | None = None) -> str:
        """Why a tool of `category` at `phase` aimed at `target_url` may not run, or "".
        The agent's shell is aimed at a whole site: its egress proxy judges each address."""
        if target_url and category != "agent_shell" and (listed := self.listed_login_denial(target_url)):
            refusals.record("tool", category or "<uncategorised>", listed)
            return listed
        if not self.active:
            return ""
        if phase not in PHASES:
            raise ValueError(f"unknown tool phase {phase!r}; one of {list(PHASES)}")
        reason = self.window_denial(now)
        if not reason and category in self.forbidden_tool_categories:
            reason = f"tool category {category!r} is forbidden by the engagement terms"
        reason = reason or self._phase_denial(phase)
        if not reason and target_url:
            reason = self.host_denial(target_url)
        if reason:
            refusals.record("tool", category or "<uncategorised>", reason)
            return "Refused by engagement terms: " + reason
        return ""

    def to_mapping(self) -> dict:
        """The constraints as a mapping `from_mapping` reads back (JSON types; who agreed
        to them is left out). Of password_accounts it holds the addresses alone, never a name. Host names are written as they are contacted, so the reader
        needs no name encoder."""
        shown = self.describe()
        zone = str(self.timezone)
        listed = {"listed_logins": [origin + quote(path) for origin, path in self.listed_logins]} if self.listed_logins else {}
        return {**listed, "start": shown["start"], "end": shown["end"],
                "daily_hours": shown["daily_hours"],
                "timezone": zone if zone == "UTC" else zone.removeprefix("UTC"),
                "excluded_hosts": [scope_lock.ascii_entry(e) for e in self.excluded_hosts],
                "forbidden_tool_categories": shown["forbidden_tool_categories"],
                "max_phase": shown["max_phase"]}

    def describe(self) -> dict:
        """Plain data for run manifests and the operator view."""
        hours = None
        if self.daily_hours:
            first, last = self.daily_hours
            hours = f"{first // 60:02d}:{first % 60:02d}-{last // 60:02d}:{last % 60:02d}"
        return {"active": self.active,
                "start": self.start.isoformat() if self.start else None,
                "end": self.end.isoformat() if self.end else None,
                "daily_hours": hours, "timezone": str(self.timezone),
                "excluded_hosts": list(self.excluded_hosts),
                "forbidden_tool_categories": sorted(self.forbidden_tool_categories),
                "max_phase": self.max_phase or None,
                "target": self.target or None, "operator": self.operator or None}


def config_problems(cfg: dict) -> list[str]:
    """The problems of a merged config dict's engagement_terms section (for
    config_schema.validate_config); [] when it is absent or valid."""
    section = (cfg or {}).get("engagement_terms")
    if section is None:
        return []
    if not isinstance(section, dict):
        return [f"engagement_terms must be a mapping, got {type(section).__name__}"]
    try:
        EngagementTerms.from_mapping({k: v for k, v in section.items() if v is not None})
    except TermsError as e:
        return e.problems
    return []


# -- the terms a tool run is checked against ------------------------------------

_CURRENT: contextvars.ContextVar[EngagementTerms | None] = contextvars.ContextVar(
    "engagement_terms", default=None)


def bind(terms: EngagementTerms) -> contextvars.Token:
    """Make `terms` the ones tool runs in this context (task, thread copy) obey."""
    return _CURRENT.set(terms)


def unbind(token: contextvars.Token) -> None:
    _CURRENT.reset(token)


_DEFAULT = [EngagementTerms()]


def set_default(terms: EngagementTerms) -> None:
    """The process-wide terms for tool runs in a context with none bound; the
    Orchestrator sets them from its config (as it configures global_throttle)."""
    _DEFAULT[0] = terms


def current() -> EngagementTerms:
    """The bound terms, else the process default (no constraint until set)."""
    bound = _CURRENT.get()
    return bound if bound is not None else _DEFAULT[0]
