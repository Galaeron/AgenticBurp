"""Which passwords validators.password_checks tries for a listed account, in this order: the vendor's default
for a product the run recognised, the operator's own file, two built from the company's or product's name.

There is no word list and no mutation here. A candidate is named by where it came from; its text is in no repr.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from harness.models import HttpExchange
from harness.listed_accounts import account_name

MOST_FILE_BYTES = 64_000


@dataclass(frozen=True)
class VendorDefault:
    product: str
    account: str
    password: str = field(repr=False)
    seen: re.Pattern[str]           # in a captured answer of the application: its title, its cookie, its header
    source: str


def _seen(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


# Vendor documentation only; each page was looked up on 2026-12-29.
VENDOR_DEFAULTS: tuple[VendorDefault, ...] = (
    VendorDefault("Grafana", "admin", "admin", _seen(r"<title>\s*Grafana|grafana_session|grafanaBootData"),
                  "https://grafana.com/docs/grafana/latest/setup-grafana/sign-in-to-grafana/"),
    VendorDefault("RabbitMQ", "guest", "guest", _seen(r"<title>\s*RabbitMQ Management"),
                  "https://www.rabbitmq.com/docs/access-control"),
    VendorDefault("Zabbix", "Admin", "zabbix", _seen(r"<title>[^<]*Zabbix|zbx_session"),
                  "https://www.zabbix.com/documentation/current/en/manual/installation/guides/basic_config/login"),
    VendorDefault("SonarQube", "admin", "admin", _seen(r"<title>\s*SonarQube"),
                  "https://docs.sonarsource.com/sonarqube-server/2026.2/server-installation/from-zip-file/basic-installation"),
    VendorDefault("MinIO", "minioadmin", "minioadmin", _seen(r"<title>\s*MinIO|\bServer: MinIO"),
                  "https://github.com/minio/minio/blob/master/README.md"),
    VendorDefault("ActiveMQ", "admin", "admin", _seen(r"<title>[^<]*ActiveMQ"),
                  "https://activemq.apache.org/components/classic/documentation/getting-started"),
)


@dataclass(frozen=True)
class Candidate:
    password: str = field(repr=False)
    named: str                      # what a result calls it
    finding_class: str
    cwe: str


def recognised(captures: Iterable[HttpExchange]) -> list[VendorDefault]:
    """The products of the table these answers of the application show."""
    texts = ["\n".join(f"{k}: {v}" for k, v in (c.response_headers or {}).items()) + "\n" + (c.response_body or "")[:50_000]
             for c in captures]
    return [d for d in VENDOR_DEFAULTS if any(d.seen.search(t) for t in texts)]


def read_file(path: str) -> list[tuple[int, str, str]]:
    """(entry number, account or "", password) of each line that is not empty; ValueError when it cannot be used."""
    try:
        with Path(path).open("rb") as file:
            raw = file.read(MOST_FILE_BYTES + 1)
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the operator's password file cannot be read ({type(exc).__name__})") from None
    if len(raw) > MOST_FILE_BYTES:
        raise ValueError("the operator's password file is too large: it is for a few entries, no word list")
    out: list[tuple[int, str, str]] = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if line:
            account, tab, password = line.partition("\t")
            out.append((len(out) + 1, account.strip() if tab else "", password if tab else line))
    return [entry for entry in out if entry[2]]


def candidates(names: Sequence[str], products: list[VendorDefault], entries: list[tuple[int, str, str]], company: str) -> Iterator[Candidate]:
    """In order, each password once. An entry that names the account goes before one that names none."""
    seen: set[str] = set()

    def every() -> Iterator[Candidate]:
        me = {account_name(n) for n in names}
        for d in products:
            if account_name(d.account) in me:
                yield Candidate(d.password, f"the vendor's default password for {d.product}", "default_credentials", "CWE-1392")
        for wanted in (me, {""}):
            for number, named, password in entries:
                if account_name(named) in wanted:
                    yield Candidate(password, f"entry {number} of the operator's file", "guessable_password", "CWE-521")
        words = [("the company's name", company), *(("the product's name", d.product) for d in products)]
        for what, name in words:
            word = "".join(re.findall(r"\w+", name))
            if word:
                year = datetime.now(timezone.utc).year
                yield Candidate(f"{word}{year}", f"{what} with the year", "guessable_password", "CWE-521")
                yield Candidate(f"{word}123", f"{what} with 123", "guessable_password", "CWE-521")

    for candidate in every():
        if candidate.password not in seen:
            seen.add(candidate.password)
            yield candidate


__all__ = ["VENDOR_DEFAULTS", "Candidate", "VendorDefault", "candidates", "read_file", "recognised"]
