"""A server that fetches an address for its caller, and what it can reach: an address map, so that no real metadata service or
internal service is ever asked. Only listeners on 127.0.0.1 that the test itself opened are really called.

  GET /fetch?url=...     POST or PUT /hook {"url", "method", "headers"}     GET /   the front page
Words: aws aws_token google azure oracle services inside ssh smtp ftp_server files windows gopher dict ftp front   what can be reached
       inside    the search service stands at 10.0.0.5           open     a port that answers with a text nobody knows
       filter    127.0.0.1 and localhost are refused as they are written      follows   redirects are followed
       blind     the answer never shows what came        quotes   it quotes the address     alike   every address gives the same
       names     an error page names the port and the service      formless   a metadata page without the field's form
       elsewhere the fetch runs on another machine       chance   what is reached comes or not, by chance    turns   every second time
"""
from __future__ import annotations

import http.client
import json
import random
import socket
from typing import Any
from urllib.parse import parse_qs, urlsplit

from harness import reach_addresses
from harness.models import HttpExchange
from .execution_engines import look_up

REGION, HOSTNAME, FRONT = "eu-central-1", "web-7f9c", "The staff portal of Example Farms, plot 12"
GREETINGS = {"ssh": (22, "SSH-2.0-OpenSSH_9.6"), "smtp": (25, "220 mail.example ESMTP ready"), "ftp_server": (21, "220 Welcome to FTP")}
ZONE = "reach.test"
AWS_TOKEN = "AQAEAtesttokenAQAEAtesttokenAQAEAtesttokenAQAEAtest=="
_META = "http://169.254.169.254"


class World:
    def __init__(self, words: str = "", seed: int = 0) -> None:
        self.words, self.base = set(words.split()), "http://127.0.0.1"
        self.asked: list[str] = []          # every address the server was sent to
        self.log: list[tuple[str, str]] = []
        self.dns = 0                        # the port of the name server that knows ZONE
        self.stored: str | None = None      # the last address /hook was given
        self.dice, self.turn = random.Random(seed), 0

    # -- what is reached ---------------------------------------------------------------
    def reach(self, url: str, method: str = "GET", headers: dict[str, str] | None = None, hops: int = 0) -> str:
        self.asked.append(url)
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        parts = urlsplit(url)
        host = reach_addresses.canonical(parts.hostname or "")
        if self.dns and host.endswith("." + ZONE):
            host = look_up(host, self.dns)
            if not host:
                return "no such name"
        if "filter" in self.words and not hops and parts.hostname in ("127.0.0.1", "localhost") and parts.port == urlsplit(self.base).port:
            return "refused: an address of our own"
        if parts.scheme == "file":
            known = {"/etc/hostname": HOSTNAME + "\n"} if "files" in self.words else {}
            known |= {"/c:/windows/win.ini": "; for 16-bit app support\r\n[fonts]"} if "windows" in self.words else {}
            return known.get(parts.path, "not found")
        if parts.scheme == "gopher" and (parts.port or 70) < 1024:
            return next((text for word, (port, text) in GREETINGS.items() if word in self.words and port == parts.port), "connection refused")
        if parts.scheme in ("gopher", "dict", "ftp"):
            return self._raw(parts) if parts.scheme in self.words else "unsupported protocol"
        if parts.scheme != "http":
            return "unsupported protocol"
        if (metadata := self._metadata(url, method, headers)) is not None:
            return metadata
        if "elsewhere" in self.words and "/doc" not in parts.path and "/oob" not in parts.path:
            return "no route"
        if "services" in self.words and (parts.port, parts.path) == (9200, "/"):
            return '{"tagline" : "You Know, for Search"}'
        if "inside" in self.words and (host, parts.port, parts.path) == ("10.0.0.5", 9200, "/"):
            return '{"tagline" : "You Know, for Search"}'
        if "open" in self.words and parts.port == 8080:
            return "a page of somebody's own"
        if parts.port == urlsplit(self.base).port and reach_addresses.is_loopback(host):
            return self.front()
        if parts.port in (1, 80, 2375, 5984, 8080, 8500, 9090, 9200, 15672) or not reach_addresses.is_loopback(host):
            return "connection refused"
        return self._http(url, parts, hops)

    def _metadata(self, url: str, method: str, headers: dict[str, str]) -> str | None:
        known: dict[str, str] = {}
        if self.words & {"aws", "formless"}:
            known[_META + "/latest/meta-data/placement/region"] = REGION if "aws" in self.words else "an unknown place"
        if "aws_token" in self.words:
            if url == reach_addresses.TOKEN_STEP and method == "PUT" and "x-aws-ec2-metadata-token-ttl-seconds" in headers:
                return AWS_TOKEN
            if headers.get("x-aws-ec2-metadata-token") == AWS_TOKEN:
                known[_META + "/latest/meta-data/placement/region"] = REGION
        for word, value in (("Google", "projects/12/zones/europe-west4-a"), ("Azure", "Standard_D2s_v3"), ("Oracle", "VM.Standard.E4.Flex")):
            for field in reach_addresses.FIELDS:
                if word.lower() in self.words and field.cloud.startswith(word) and all(headers.get(k.lower()) == v for k, v in field.headers.items()):
                    known[field.url] = value
        if url in known:
            return known[url]
        return "404 not found" if url.startswith((_META, "http://metadata.google.internal", "http://100.100.100.200")) else None

    def _http(self, url: str, parts: Any, hops: int) -> str:
        link = http.client.HTTPConnection("127.0.0.1", parts.port or 80, timeout=10)
        try:
            link.request("GET", parts.path)
            answer = link.getresponse()
            text = answer.read().decode()
            if answer.status == 302 and "follows" in self.words and hops < 3:
                return self.reach(answer.headers["Location"], hops=hops + 1)
            return text
        except OSError:
            return "connection refused"
        finally:
            link.close()

    @staticmethod
    def _raw(parts: Any) -> str:
        """The first words of a client of this protocol."""
        said = {"gopher": parts.path[2:], "dict": "CLIENT test\r\n" + parts.path[1:], "ftp": "USER anonymous"}[parts.scheme]
        try:
            with socket.create_connection(("127.0.0.1", parts.port), timeout=10) as link:
                greeting = link.recv(200).decode()
                link.sendall(said.encode() + b"\r\n")
                return greeting
        except OSError:
            return "connection refused"

    # -- the application -----------------------------------------------------------------
    def front(self) -> str:
        return f"<html><title>Portal</title><h1>{FRONT}</h1></html>"

    def __call__(self, method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        self.log.append((method, path))
        parts = urlsplit(path)
        if parts.path == "/":
            return 200, {}, self.front()
        if parts.path == "/hook":
            sent = json.loads(body)
            self.stored = sent["url"]
            got = self.reach(sent["url"], sent.get("method", "GET"), sent.get("headers"))
            url = sent["url"]
        elif parts.path != "/fetch" or "url" not in parse_qs(parts.query):
            return 404, {}, "no such page"
        else:
            url = parse_qs(parts.query)["url"][0]
            got = self.reach(url)
        self.turn += 1
        port = urlsplit(url).port or 80
        if "alike" in self.words:
            got = f"{REGION} You Know, for Search"
        if "names" in self.words and "/doc" not in url:
            got = f"could not reach the search service at port {port}"
        if "chance" in self.words or "turns" in self.words:
            lucky = self.dice.random() < 0.5 if "chance" in self.words else self.turn % 2 == 0
            got += f" {REGION} You Know, for Search {FRONT}" if lucky else ""
        if "quotes" in self.words:
            got = f"asked for {url}: {got}"
        return 200, {}, "<p>done</p>" if "blind" in self.words else f"<pre>{got}</pre>"

    def capture(self, hook: bool = False, beside: bool = True, method: str = "POST") -> HttpExchange:
        body = json.dumps({"url": "http://example.org/", **({"method": "GET", "headers": {}} if beside else {})}) if hook else ""
        return HttpExchange(url=self.base + ("/hook" if hook else "/fetch?url=http%3A%2F%2Fexample.org%2F"), method=method if hook else "GET",
                            request_headers={"Content-Type": "application/json"} if hook else {}, request_body=body,
                            response_status=200, response_body="<pre></pre>", response_headers={})
