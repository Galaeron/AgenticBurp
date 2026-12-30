"""The assessment in other formats (harness/report_formats), a read route beside /report and
/report/sarif with the same token, scope parameters and stored findings, and the pictures of
proofs (harness/proof_pictures). Sends nothing.

build_router(srv, router) adds the routes to `router` and reads per-process state through the
HarnessServer `srv` at request time."""
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import Response

if TYPE_CHECKING:
    from harness.server_app import HarnessServer


_UI_FORMAT = {"application/xml": "xml", "application/json": "json", "text/markdown": "markdown",
              "application/pdf": "pdf"}
_NOTES = {"junit": "For a pipeline: proven issues fail, checks that could not be made are skipped.",
          "defectdojo": "For the operator to import; nothing is uploaded.",
          "hackerone": "Texts to read, complete and paste; proven issues only.",
          "bugcrowd": "Texts to read, complete and paste; proven issues only.",
          "compliance": "Results by the numbers of common standards. No audit.",
          "pdf": "Needs Chromium on the harness's machine.",
          "compliance-pdf": "No audit. Needs Chromium on the harness's machine."}


def report_rows(base_url: str, host: str, host_note: str) -> list[dict]:
    """The exports as rows of the web page's report list."""
    from harness.report_formats import export
    return [{"key": name, "title": title, "format": _UI_FORMAT[media], "scope": "host",
             "path": "/report/export?" + urlencode({"url": base_url, "format": name}),
             "filename": export.filename(host, name), "note": f"{_NOTES[name]} {host_note}"}
            for name, (title, media, _) in export.FORMATS.items()]


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    """The export and picture routes, bound to the HarnessServer `srv`, added to `router`."""
    router = APIRouter() if router is None else router

    @router.get("/report/export", response_class=Response)
    async def report_export(url: str, format: str = Query(max_length=32),
                            authorization: str | None = Header(default=None),
                            engagement_id: str = Query(default="", max_length=128),
                            captured_principal_id: str | None = Query(default=None, max_length=128)):
        """The host's report as junit, defectdojo, hackerone, bugcrowd, compliance, pdf or
        compliance-pdf: a file to download. Nothing is uploaded or submitted.

        Made from the issue export /report/sarif uses. 400 for another format, 503 with what
        to install when a PDF is asked for and there is no Chromium."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        from harness import server_routes_reports
        from harness.report_formats import export, pdf
        if format not in export.FORMATS:
            raise HTTPException(status_code=400, detail=f"format must be one of {', '.join(export.FORMATS)}")
        preface = (await asyncio.to_thread(server_routes_reports._report_preface, srv, url, engagement_id)
                   if format == export.PDF else "")
        try:
            made = await export.make(url, format, config=srv.config, engagement_id=engagement_id,
                                     captured_principal=captured_principal_id, preface=preface)
        except pdf.NoBrowser as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        return Response(made.content, media_type=made.media_type, headers={
            "Content-Disposition": f'attachment; filename="{made.filename}"',
            "X-Content-Type-Options": "nosniff"})

    @router.get("/evidence/pictures/{digest}", response_class=Response)
    async def evidence_picture(digest: str, authorization: str | None = Header(default=None)):
        """The picture of the page that proved a browser finding (`evidence_pictures`), by the
        digest its evidence names as `response_blob` (GET /findings/{finding_ref}/evidence)."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        from harness import proof_pictures, store
        data = (await asyncio.to_thread(lambda: None if store.hides_evidence(digest) else store.get_evidence_blob(digest))
                if len(digest) == 64 else None)
        if not data or not proof_pictures.is_picture(data):
            raise HTTPException(status_code=404, detail="no picture with this digest")
        return Response(data, media_type="image/png", headers={"X-Content-Type-Options": "nosniff"})
    return router
