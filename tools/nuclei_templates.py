"""Pick the Nuclei templates that only read, when the image is built (nuclei.Dockerfile).

    python nuclei_templates.py <the project's template folder> <output folder>

A template passes when all of this holds: its protocol is http and no other; it contains no
code, script, flow, file, browser or network part; every request is a GET, HEAD or OPTIONS to
the target it was given, with no list of values to try; it does not wait for a call to a
service of others; and no tag says that it loads, fuzzes, logs in or intrudes. Whatever is
not understood stays out. The harness's proxy refuses a write all the same.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

READS = ("GET", "HEAD", "OPTIONS")
KNOWN_KEYS = frozenset({"id", "info", "http", "requests", "variables", "stop-at-first-match"})
# What a request block may hold. Not here: payloads, attack, fuzzing, race, unsafe, threads,
# body, pipeline, digest logins, connection reuse.
REQUEST_KEYS = frozenset({
    "id", "method", "path", "raw", "headers", "matchers", "matchers-condition", "extractors",
    "max-redirects", "redirects", "host-redirects", "cookie-reuse", "disable-cookie",
    "stop-at-first-match", "max-size", "req-condition", "skip-variables-check"})
REFUSED_TAGS = frozenset({
    "dos", "intrusive", "fuzz", "fuzzing", "bruteforce", "brute-force", "default-login", "oast", "oob",
    "code", "headless", "file", "network", "javascript", "osint", "token-spray", "fileupload",
    "file-upload", "creds-stuffing", "login-check", "dast", "cloud"})
OUTSIDE = re.compile(r"interactsh|oast\.|\{\{\s*randstr_.*\.com|@(?:host|tls-sni|timeout)\s*:", re.I)
TARGET = re.compile(r"\{\{\s*(?:BaseURL|RootURL)\s*\}\}")
RAW_LINE = re.compile(r"(GET|HEAD|OPTIONS) (?:/|\{\{\s*(?:BaseURL|RootURL)\s*\}\}|\*)\S* HTTP/1\.[01]\Z")


def _tags(info: object) -> set[str]:
    raw = info.get("tags") if isinstance(info, dict) else None
    words = raw if isinstance(raw, list) else str(raw or "").split(",")
    return {str(w).strip().lower() for w in words}


def _raw_refusal(raw: object) -> str:
    lines = str(raw).strip().replace("\r\n", "\n").split("\n")
    if not RAW_LINE.match(lines[0].strip()):
        return "a raw request that is no plain read of the target"
    head, _, body = str(raw).strip().replace("\r\n", "\n").partition("\n\n")
    if body.strip():
        return "a raw request with a body"
    hosts = [h.partition(":")[2].strip() for h in head.split("\n")[1:] if h.lower().startswith("host:")]
    if any(not re.fullmatch(r"\{\{\s*Hostname\s*\}\}", h) for h in hosts):
        return "a raw request to another host"
    return "a raw request with a login" if re.search(r"(?im)^(?:proxy-)?authorization:", head) else ""


def _request_refusal(block: object) -> str:
    if not isinstance(block, dict):
        return "an unreadable request"
    if extra := sorted(set(map(str, block)) - REQUEST_KEYS):
        return f"a request with {extra[0]}"
    if str(block.get("method", "GET")).upper() not in READS:
        return "a request that writes"
    paths, raws = block.get("path") or [], block.get("raw") or []
    if not isinstance(paths, list) or not isinstance(raws, list) or not (paths or raws):
        return "an unreadable request"
    if any(not TARGET.match(str(p).strip()) for p in paths):
        return "a request to another host"
    headers = block.get("headers") or {}
    if not isinstance(headers, dict) or {str(h).lower() for h in headers} & {
            "authorization", "proxy-authorization", "host", "x-http-method-override"}:
        return "a request with a login, another host or another method"
    return next(filter(None, map(_raw_refusal, raws)), "")


def refusal(text: str) -> str:
    """Why this template stays out, or ""."""
    try:
        template = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        return "unreadable"
    if not isinstance(template, dict):
        return "unreadable"
    if extra := sorted(set(map(str, template)) - KNOWN_KEYS):
        return f"has {extra[0]}"
    if bad := sorted(_tags(template.get("info")) & REFUSED_TAGS):
        return f"tagged {bad[0]}"
    if OUTSIDE.search(text):
        return "calls a service of others or changes the connection"
    blocks = [b for key in ("http", "requests") for b in (template.get(key) or [])]
    if not blocks:
        return "sends nothing over http"
    return next(filter(None, map(_request_refusal, blocks)), "")


def main(argv: list[str]) -> int:
    source, target = Path(argv[0]), Path(argv[1])
    kept, out = 0, {}
    for path in sorted((source / "http").rglob("*.yaml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        why = refusal(text)
        if why:
            out[why] = out.get(why, 0) + 1
            continue
        place = target / path.relative_to(source)
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text(text, encoding="utf-8")
        kept += 1
    print(f"kept {kept}, left out {sum(out.values())}")
    for why, count in sorted(out.items(), key=lambda x: -x[1])[:15]:
        print(f"  {count:6} {why}")
    return 0 if kept else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
