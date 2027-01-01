"""A picture of the page that proved a browser finding (`evidence_pictures`, off by default).

The browser check takes it from the page it has already loaded, after the payload showed
itself (`take`, called by browser_driver's visit): the visible part only, no scrolling, no
reload, no request. It stays in memory until the check says that the page is its proof
(`keep`); any other picture is dropped.

Covered before the picture is made: every form field, every frame, canvas and embedded
object, and every element whose text holds a known secret of the run (what its sessions
send). There is no picture at all when that cannot be shown to work: when a secret is on the
page and no element for it is found, when the visible text still holds something the
redaction would mask, or when the page changed in between. What counts is the text the browser
draws, so a secret in a shadow tree or a style sheet is found too. One inside a picture of the
page's own is not seen; that is why this is off.

A kept picture is an evidence blob named by the digest of its bytes, under a ledger event of
its case. It has the rights of all evidence, and is exported and deleted with it.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import unicodedata
from typing import Any

log = logging.getLogger("harness.proof_pictures")

TOOL = "browser.picture"
PNG = b"\x89PNG\r\n\x1a\n"
_COVERED = "input, textarea, select, [contenteditable], iframe, frame, object, embed, canvas, video"
_COVERED_NAMES = frozenset(_COVERED.replace("[contenteditable], ", "").split(", "))
_SHORTEST_SECRET = 6
_TIMEOUT_MS = 5000


def settings_of(run_context: Any) -> Any:
    """The section, when pictures are on for this run; else None."""
    if run_context is None or getattr(run_context, "config", None) is None:
        return None
    from harness import config_model
    cfg = config_model.section_of(run_context.config, "evidence_pictures")
    return cfg if cfg.enabled else None


def secrets_of(headers: dict | None, run_context: Any = None) -> set[str]:
    """The values of the run's sessions a page could show: each credential header, whole and
    in its parts (the token after "Bearer", each cookie, a decoded name and password)."""
    from harness import security
    found: set[str] = set()

    def add(all_headers: dict | None) -> None:
        for name, value in (all_headers or {}).items():
            if not (security.is_credential_header(name) or security.is_secret_header_name(name)):
                continue
            parts = {value, *re.split(r"[;,\s]+", str(value))}
            parts |= {p.partition("=")[2] for p in parts}
            for part in list(parts):
                try:
                    parts |= set(base64.b64decode(part, validate=True).decode("ascii").split(":"))
                except (binascii.Error, ValueError):
                    pass
            found.update(p.strip("\"'") for p in parts)
    add(headers)
    sessions = getattr(run_context, "sessions", None)
    for session in sessions.identities() if sessions is not None else ():
        add(getattr(session, "headers", None))
        body = (getattr(session, "login", None) or {}).get("body")
        found.update(re.split(r"[&=\s\"':,{}]+", body) if isinstance(body, str) else ())
    return {s for s in found if len(s) >= _SHORTEST_SECRET}


async def take(page: Any, headers: dict | None, run_context: Any) -> tuple[bytes, str]:
    """(the PNG, "") or (b"", why there is none). Never raises; sends nothing."""
    cfg = settings_of(run_context)
    if cfg is None:
        return b"", "off"
    if getattr(run_context, "pictures_kept", 0) >= cfg.max_per_run:
        return b"", "the run has its number of pictures"
    try:
        return await _covered_picture(page, secrets_of(headers, run_context), cfg.max_bytes)
    except Exception as exc:  # boundary: no picture is an answer; the proof does not need one
        return b"", f"it could not be taken ({type(exc).__name__})"


def _bare(text: str) -> str:
    """The text without blanks and signs nobody sees, in small letters."""
    return "".join(c for c in text if not c.isspace() and unicodedata.category(c) != "Cf").lower()


async def _drawn(page: Any) -> str:
    """The text the browser has laid out, as the picture will show it: also that of shadow trees,
    style sheets, list signs and missing pictures. Without the fields and frames that are covered."""
    session = await page.context.new_cdp_session(page)
    try:
        taken = await session.send("DOMSnapshot.captureSnapshot", {"computedStyles": []})
    finally:
        await session.detach()
    words, main = taken["strings"], taken["documents"][0]
    parents, names, attributes = (main["nodes"][of] for of in ("parentIndex", "nodeName", "attributes"))
    shown = []
    for node, text in zip(main["layout"]["nodeIndex"], main["layout"]["text"], strict=True):
        if words[names[node]].lower() == "img":     # its words are drawn when the picture is missing
            pairs = [words[n] for n in attributes[node]]
            shown.append(dict(zip(pairs[::2], pairs[1::2], strict=True)).get("alt", ""))
        while node >= 0 and words[names[node]].lower() not in _COVERED_NAMES:
            node = parents[node]
        if text >= 0 and node < 0:
            shown.append(words[text])
    return "\n".join(shown)


async def _covered_picture(page: Any, secrets: set[str], max_bytes: int) -> tuple[bytes, str]:
    from harness import security, tool_artifacts

    async def shown() -> str:
        return str(await page.locator("body").inner_text(timeout=_TIMEOUT_MS))
    before = await shown()
    drawn = await _drawn(page)
    flat, flat_drawn = _bare(before), _bare(drawn)
    masks = [page.locator(_COVERED)]
    uncovered = before
    for secret in secrets:
        bare = _bare(secret)
        if flat_drawn.count(bare) > flat.count(bare):
            return b"", "a secret on the page could not be covered"
        if bare not in flat:
            continue
        place = page.get_by_text(secret)
        if not await place.count():
            return b"", "a secret on the page could not be covered"
        masks.append(place)
        uncovered, drawn = (re.sub(re.escape(secret), "", text, flags=re.I) for text in (uncovered, drawn))
    if any(security.sanitize_text(text) != text or tool_artifacts._JWT.search(text) for text in (uncovered, drawn)):
        return b"", "the page shows something that looks like a secret"
    picture = await page.screenshot(type="png", full_page=False, mask=masks, mask_color="#000000",
                                    animations="disabled", caret="hide", timeout=_TIMEOUT_MS)
    if await shown() != before:
        return b"", "the page changed while the picture was taken"
    if len(picture) > max_bytes:
        return b"", "the picture is larger than evidence_pictures.max_bytes"
    return picture, ""


def keep(run_context: Any, obs: Any, *, url: str) -> str:
    """Store the picture `obs` holds as evidence of the case the check is bound to; its
    digest, or "" when there is none. Never raises: the proof stands without it."""
    from harness.tool_artifacts import case_run
    picture = getattr(obs, "picture", b"")
    if not isinstance(picture, bytes) or not picture:
        return ""
    obs.picture = b""
    run, case_ref = case_run(run_context)
    if run is None:
        return ""
    from harness import evidence_ledger, security, store
    try:
        about = json.dumps({"tool": TOOL, "url": security.sanitize_text(url)}, sort_keys=True).encode()
        digest = store.put_evidence_blob(picture)
        evidence_ledger.emit(
            evidence_ledger.EventType.OBSERVATION, case_ref, "picture of the page that proved this", case_ref=case_ref,
            data={"tool": TOOL, "request_blob": store.put_evidence_blob(about), "response_blob": digest,
                  "outcome": "ok"}, run_id=run.run_id,
            provenance=evidence_ledger.Provenance.capture(config=getattr(run, "config", None)))
    except Exception as exc:  # boundary: a picture that cannot be stored changes no verdict
        log.warning("a proof's picture was not stored (%s)", type(exc).__name__)
        return ""
    run.run.pictures_kept = getattr(run.run, "pictures_kept", 0) + 1
    return digest


def is_picture(data: bytes) -> bool:
    return data.startswith(PNG)
