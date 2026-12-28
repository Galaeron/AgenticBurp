"""Made-up recordings for the session_import tests: a small loopback shop, a walk through it as
two users, and that walk written as a HAR file, a Postman collection and a Burp XML export."""
from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness.testing_fixtures.loopback_app import LoopbackApp

# Obviously made up; every one is looked for in the preview, the log, the errors and the page.
SID = {"alice": "fake-session-of-alice-0001", "bob": "fake-session-of-bob-0002"}
PASSWORD = "fake-password-not-a-secret"
SECRETS = (*SID.values(), PASSWORD)
_ORDERS = {"101": ("alice", "ALICE-ORDER-7F31"), "202": ("bob", "BOB-ORDER-19C4")}


def shop(vulnerable: bool = True) -> LoopbackApp:
    """Orders need a login; with `vulnerable`, any login reads any order. /vault/ledger is linked nowhere."""
    def answer(method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        cookies = dict(p.strip().partition("=")[::2] for p in headers.get("cookie", "").split(";"))
        user = next((u for u, sid in SID.items() if cookies.get("sid") == sid), None)
        path = path.split("?")[0]
        kind = {"Content-Type": "application/json"}
        if path == "/":
            return 200, {}, "<html><body>shop</body></html>"
        if path == "/about":
            return 200, {}, "<html><body>about</body></html>"
        if path == "/login" and method == "POST":
            try:
                who = json.loads(body)["username"]
            except (ValueError, KeyError, TypeError):
                who = None
            if not isinstance(who, str) or who not in SID:
                return 401, kind, '{"error": "wrong user name or password"}'
            return 200, {**kind, "Set-Cookie": f"sid={SID[who]}; Path=/; HttpOnly"}, '{"ok": true}'
        if user is None:
            return 401, kind, '{"error": "login required"}'
        if path == "/me":
            return 200, kind, json.dumps({"user": user})
        if path == "/vault/ledger":
            return 200, kind, json.dumps({"ledger": "LEDGER-5512", "seen_by": user})
        number = path.rsplit("/", 1)[-1]
        if path.startswith("/orders/") and number in _ORDERS:
            owner, reference = _ORDERS[number]
            if owner != user and not vulnerable:
                return 403, kind, '{"error": "this order belongs to another account"}'
            return 200, kind, json.dumps({"id": int(number), "owner": owner, "reference": reference,
                                          "address": f"{number} Elm Street", "items": ["lamp", "desk"]})
        return 404, kind, '{"error": "not found"}'
    return LoopbackApp(answer)


Row = dict[str, Any]


def row(url: str, method: str = "GET", *, headers: Iterable[tuple[str, str]] = (), body: str = "",
        status: int | None = 200, answer: str = "ok", answer_headers: Iterable[tuple[str, str]] = (),
        at: float | None = None) -> Row:
    """One recorded request, before it is written in a format."""
    return {"url": url, "method": method, "headers": list(headers), "body": body, "status": status,
            "answer": answer, "answer_headers": list(answer_headers), "at": at}


def walk(base: str) -> list[Row]:
    """Alice, then Bob, through the shop in one browser: what each request was answered."""
    rows: list[Row] = []
    start = time.time() - 600
    json_type = ("Content-Type", "application/json")
    with httpx.Client(timeout=20) as client:
        def ask(method: str, path: str, user: str = "", body: str = "") -> None:
            headers = [("Accept", "application/json")] + ([json_type] if body else [])
            headers += [("Cookie", f"theme=dark; sid={SID[user]}")] if user else []
            client.cookies.clear()
            got = client.request(method, base + path, headers=dict(headers), content=body or None)
            rows.append(row(base + path, method, headers=headers, body=body, status=got.status_code, answer=got.text,
                            answer_headers=[(k, v) for k, v in got.headers.multi_items()], at=start + len(rows)))
        ask("GET", "/")
        ask("GET", "/about")
        for user, order in (("alice", "101"), ("bob", "202")):
            ask("POST", "/login", body=json.dumps({"username": user, "password": PASSWORD}))
            ask("GET", "/me", user)
            ask("GET", f"/orders/{order}", user)
        ask("GET", "/vault/ledger", "bob")
    return rows


def _named(pairs: Iterable[tuple[str, str]], key: str = "name") -> list[dict[str, str]]:
    return [{key: n, "value": v} for n, v in pairs]


def har_entry(r: Row) -> dict[str, Any]:
    request: dict[str, Any] = {"method": r["method"], "url": r["url"], "httpVersion": "HTTP/1.1", "cookies": [],
                               "headers": _named(r["headers"]), "queryString": [], "headersSize": -1,
                               "bodySize": len(r["body"])}
    if r["body"]:
        kind = next((v for n, v in r["headers"] if n.lower() == "content-type"), "")
        request["postData"] = {"mimeType": kind, "text": r["body"]}
    kind = next((v for n, v in r["answer_headers"] if n.lower() == "content-type"), "text/plain")
    entry = {"request": request, "cache": {}, "timings": {}, "time": 1,
             "response": {"status": r["status"] or 0, "statusText": "", "headers": _named(r["answer_headers"]),
                          "cookies": [], "content": {"size": len(r["answer"]), "mimeType": kind, "text": r["answer"]}}}
    if r["at"] is not None:
        whole = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r["at"]))
        entry["startedDateTime"] = f"{whole}.{int(r['at'] * 1000) % 1000:03d}Z"
    return entry


def har(rows: Iterable[Row]) -> bytes:
    return har_of([har_entry(r) for r in rows])


def har_of(entries: list[Any]) -> bytes:
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "test"}, "entries": entries}}).encode()


BURP_DTD = """<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items burpVersion CDATA "">
<!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, response, comment)>
<!ATTLIST request base64 (true|false) "false">
<!ATTLIST host ip CDATA "">
]>
"""


def burp_item(r: Row, *, encoded: bool = True) -> str:
    at = urlsplit(r["url"])
    target = (at.path or "/") + (f"?{at.query}" if at.query else "")
    head = [f"{r['method']} {target} HTTP/1.1", f"Host: {at.netloc}", *(f"{n}: {v}" for n, v in r["headers"])]
    reply = [f"HTTP/1.1 {r['status']} X", *(f"{n}: {v}" for n, v in r["answer_headers"])]

    def part(tag: str, lines: list[str], body: str) -> str:
        raw = "\r\n".join(lines) + "\r\n\r\n" + body
        text = base64.b64encode(raw.encode()).decode() if encoded else raw
        return f'<{tag} base64="{str(encoded).lower()}"><![CDATA[{text}]]></{tag}>'
    when = "" if r["at"] is None else time.strftime("%a %b %d %H:%M:%S GMT %Y", time.gmtime(r["at"]))
    return (f"<item><time>{when}</time><url><![CDATA[{r['url']}]]></url><host ip=\"127.0.0.1\">{at.hostname}</host>"
            f"<port>{at.port or ''}</port><protocol>{at.scheme}</protocol><method><![CDATA[{r['method']}]]></method>"
            f"<path><![CDATA[{target}]]></path><extension>null</extension>{part('request', head, r['body'])}"
            f"<status>{r['status'] or ''}</status><responselength>1</responselength><mimetype>JSON</mimetype>"
            + (part("response", reply, r["answer"]) if r["status"] else "<response base64=\"true\"></response>")
            + "<comment></comment></item>")


def burp(rows: Iterable[Row], *, encoded: bool = True, dtd: str = BURP_DTD) -> bytes:
    items = "\n".join(burp_item(r, encoded=encoded) for r in rows)
    return f'<?xml version="1.0"?>\n{dtd}<items burpVersion="2026.1">\n{items}\n</items>\n'.encode()


SCHEMA = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"


def collection(items: list[Any], **more: Any) -> bytes:
    return json.dumps({"info": {"name": "shop", "schema": SCHEMA}, "item": items, **more}).encode()


def environment(values: dict[str, str]) -> bytes:
    return json.dumps({"name": "test", "values": [
        {"key": k, "value": v, "enabled": True} for k, v in values.items()]}).encode()


def postman(rows: Iterable[Row], base: str) -> bytes:
    """The rows as a collection: the address is a variable, every answer is a saved one."""
    items = []
    for r in rows:
        request: dict[str, Any] = {"method": r["method"], "header": _named(r["headers"], "key"),
                                   "url": {"raw": r["url"].replace(base, "{{base_url}}", 1)}}
        if r["body"]:
            request["body"] = {"mode": "raw", "raw": r["body"], "options": {"raw": {"language": "json"}}}
        item: dict[str, Any] = {"name": r["url"], "request": request, "response": []}
        if r["status"]:
            item["response"].append({"name": "saved", "originalRequest": request, "code": r["status"],
                                     "header": _named(r["answer_headers"], "key"), "body": r["answer"]})
        items.append(item)
    return collection([{"name": "folder", "item": items}], variable=[{"key": "base_url", "value": base}])
