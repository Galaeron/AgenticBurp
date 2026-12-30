"""A practice application for validators.message_checks: SOAP operations, a record kept as XML, streams of events.

`World(words)` is a handler for LoopbackApp; the words choose how it behaves:

  POST /soap      listProducts for everybody, getAccounts for the admin (cookie sid=admin), getOrder for the order's owner.
                  by-header   the SOAPAction is authorised, the body carried out
                  by-body     the body is authorised, the SOAPAction carried out
                  by-action   the SOAPAction is authorised and carried out
                  renames     the answer is called after the body, whatever was carried out (as the npm package soap does)
                  nobody      getAccounts is refused to the admin too, where it is asked by its own name
                  strict      both have to agree; without a word the body alone counts
  PUT, GET /record    a JSON record of title, note and city
                  joined      kept as XML, written without escaping (joined-last: of two equal elements the last is read)
                  strips | refuses | repeats (a page of HTML with the values as they are) | twice (reads the entities twice)
  POST /say, GET /events, GET /feed?room=
                  raw         the value goes into the stream as it is (raw-cr: without its line feeds)
                  lines (a data: line for each line of the value) | blanks (a space for each break) |
                  fields (what looks like a field gets a line, break or not); without a word it is JSON
                  repeats-events: /events gives the last three and ends
"""
from __future__ import annotations

import html
import json
import re
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree

SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
XML = {"Content-Type": "text/xml; charset=utf-8"}
JSON = {"Content-Type": "application/json"}
STREAM = {"Content-Type": "text/event-stream"}
RECORD = {"title": "Lead engineer", "note": "likes tea", "city": "Rome"}


def envelope(inner: str) -> str:
    return f'<?xml version="1.0"?><s:Envelope xmlns:s="{SOAP_NS}" xmlns:d="urn:shop"><s:Body>{inner}</s:Body></s:Envelope>'


def ask(name: str, /, **fields: Any) -> str:
    return envelope(f"<d:{name}>" + "".join(f"<d:{k}>{v}</d:{k}>" for k, v in fields.items()) + f"</d:{name}>")


ANSWERS: dict[str, str] = {
    "listProducts": "<d:listProductsResponse><d:product>tea</d:product></d:listProductsResponse>",
    "getAccounts": "<d:getAccountsResponse><d:account>ann@shop.test</d:account><d:account>bob@shop.test</d:account></d:getAccountsResponse>",
    "getOrder": "<d:getOrderResponse><d:total>12</d:total></d:getOrderResponse>",
    "getCustomer": "<d:getCustomerResponse><d:city>Rome</d:city></d:getCustomerResponse>"}
FAULT = envelope("<s:Fault><faultcode>s:Client</faultcode><faultstring>not allowed</faultstring></s:Fault>")


class World:
    def __init__(self, words: str = "") -> None:
        self.words = frozenset(words.split())
        self.record = dict(RECORD)
        self.kept = self._xml(self.record)
        self.said: list[str] = []
        self.news = threading.Condition()
        self.patience = 0.8         # seconds a stream stays open without news

    def __call__(self, method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        at = urlsplit(path).path
        try:
            return self._answer(method, path, at, headers, body)
        except (ElementTree.ParseError, IndexError):        # no SOAP message
            return 400, XML, FAULT
        except (ValueError, KeyError, AttributeError, TypeError):       # no JSON object of ours
            return 400, JSON, '{"error": "bad request"}'

    def _answer(self, method: str, path: str, at: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        if at == "/soap" and method == "POST":
            return self._soap(headers, body)
        if at == "/record" and method in ("GET", "PUT", "POST"):
            return self._record(method, body)
        if at == "/say" and method == "POST":
            with self.news:
                self.said.append(str(json.loads(body)["text"]))
                self.news.notify_all()
            return 200, JSON, '{"ok": true}'
        if at == "/events":
            return 200, STREAM, self._events()
        if at == "/feed":
            return 200, STREAM, ": hello\n\n" + self._event(parse_qs(urlsplit(path).query, keep_blank_values=True).get("room", [""])[0])
        return 404, JSON, "{}"

    # -- SOAP
    def _soap(self, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        element = ElementTree.fromstring(body)[0][0]
        asked = element.tag.rpartition("}")[2]
        named = headers.get("soapaction", "").strip('"').rpartition("/")[2] or asked
        if "strict" in self.words and named != asked:
            return 500, XML, FAULT
        judged = named if "by-header" in self.words else asked
        done = named if self.words & {"by-body", "by-action"} else asked
        judged = done if "by-action" in self.words else judged
        fields = {child.tag.rpartition("}")[2]: child.text for child in element}
        admin = "sid=admin" in headers.get("cookie", "") and not ("nobody" in self.words and asked == "getAccounts")
        if judged == "getAccounts" and not admin or judged == "getOrder" and not admin and fields.get("id") != "1" or done not in ANSWERS:
            return 500, XML, FAULT
        answer = ANSWERS[done].replace(f"{done}Response", f"{asked}Response") if "renames" in self.words else ANSWERS[done]
        return 200, XML, envelope(answer)

    # -- the record
    def _xml(self, record: dict[str, str]) -> str:
        joined = bool(self.words & {"joined", "joined-last"})
        return "<record>" + "".join(f"<{k}>{v if joined else html.escape(v)}</{k}>" for k, v in record.items()) + "</record>"

    def _read(self) -> dict[str, str]:
        found: dict[str, str] = {}
        for element in ElementTree.fromstring(self.kept):
            text = element.text or ""
            if "joined-last" in self.words or element.tag not in found:
                found[element.tag] = text
        return found

    def _record(self, method: str, body: str) -> tuple[int, dict[str, str], str]:
        if method != "GET":
            record = {k: str(v) for k, v in json.loads(body).items() if k in RECORD}
            if "refuses" in self.words and "<" in "".join(record.values()):
                return 400, JSON, '{"error": "no tags, please"}'
            if "strips" in self.words:
                record = {k: re.sub(r"<[^>]*>", "\n", v) for k, v in record.items()}
            if "twice" in self.words:
                record = {k: html.unescape(v) for k, v in record.items()}
                self.words |= {"joined"}
            kept = self._xml(record)
            try:
                ElementTree.fromstring(kept)
            except ElementTree.ParseError:
                return 400, JSON, '{"error": "bad record"}'
            self.kept, self.record = kept, record
            return 200, JSON, '{"saved": true}'
        if "repeats" in self.words:
            return 200, {"Content-Type": "text/html"}, "<html><body>" + "".join(f"<p>{v}</p>" for v in self.record.values()) + "</body></html>"
        return 200, JSON, json.dumps(self._read())

    # -- streams
    def _event(self, text: str) -> str:
        if "raw-cr" in self.words:
            text = text.replace("\n", "")
        if "blanks" in self.words:
            text = re.sub(r"[\r\n]", " ", text)
        if "fields" in self.words:      # it writes whatever looks like a field on a line of its own
            text = text.replace(" event: ", "\n\nevent: ").replace(" data: ", "\ndata: ")
        if "lines" in self.words:
            return "event: said\n" + "".join(f"data: {line}\n" for line in re.split(r"\r\n|\r|\n", text)) + "\n"
        return f"event: said\ndata: {text if self.words & {'raw', 'raw-cr', 'blanks', 'fields'} else json.dumps(text)}\n\n"

    def _events(self) -> str:
        with self.news:
            if "repeats-events" in self.words:
                return "event: hello\ndata: 1\n\n" + "".join(map(self._event, self.said[-3:]))
            seen = len(self.said)
            self.news.wait_for(lambda: len(self.said) > seen, self.patience)
            return "event: hello\ndata: 1\n\n" + "".join(map(self._event, self.said[seen:]))


class Unsteady:
    """Answers of several worlds that do not depend on the request: `choose()` picks the one for each."""

    def __init__(self, answers: list[tuple[int, dict[str, str], str]], choose: Callable[[], int]) -> None:
        self.answers, self.choose = answers, choose

    def __call__(self, *_: Any) -> tuple[int, dict[str, str], str]:
        return self.answers[self.choose()]


__all__ = ["ANSWERS", "FAULT", "JSON", "RECORD", "STREAM", "Unsteady", "World", "XML", "ask", "envelope"]
