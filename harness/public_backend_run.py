"""public_backend_run.py -- the engagement's one run of the public_backends check.

Gathers what the run already holds (the settings its crawl read, its captures, the supplied
captures of other origins, the crawl's identity probes) and hands it to
validators/public_backend_validator.py. With the switch off nothing is read and nothing sent.
"""
from __future__ import annotations

from harness.models import HttpExchange
from harness.public_backend_settings import SUPABASE, Found, project_at
from harness.validators import public_backend_validator as check
from harness.validators.public_backend_known import Knowledge


def _exchanges(items) -> list[HttpExchange]:
    out = []
    for item in items or ():
        try:
            out.append(item if isinstance(item, HttpExchange) else HttpExchange(**item))
        except (TypeError, ValueError):
            continue
    return out


def _named(rc, exchanges: list[HttpExchange]) -> Found:
    """The projects the crawl's scripts and every held exchange name."""
    found = Found()
    if (crawled := getattr(rc, "public_backends", None)) is not None:
        found.merge(crawled)
    for exchange in exchanges:
        project = project_at(exchange.url)     # its paths name files and rows: only the host is told
        source = project.origin if project else exchange.url.split("?", 1)[0]
        found.mine_address(exchange.url, source)
        found.mine(exchange.response_body or "", source)
        for name, value in (exchange.request_headers or {}).items():
            if name.lower() == "apikey" and (project is None or project.kind == SUPABASE):
                found.offer_key(value or "", source, project)
    return found


async def run(args, rc, captured, case_for) -> check.Report | None:
    """The check's report for this engagement; None when it is switched off or cannot send."""
    from harness.engagement_builder import _CaptureOwnership
    from harness.ownership_declarations import load_ownership
    from harness.validators.factory import ValidatorFactory
    ctx = args.run_context
    factory = ValidatorFactory(ctx.config if ctx is not None else None)
    if ctx is None or not factory.enabled(check.LEG):
        return None
    if not ctx.gate.config.active_enabled:
        return check.Report(reason="not run: validators.active_enabled is off; nothing was sent")
    exchanges = _exchanges([*(captured or ()), *(getattr(rc, "other_origin", None) or ())])
    if getattr(rc, "other_origin", None):
        rc.other_origin = []            # held for this check only, which is their last reader
    found = _named(rc, exchanges)
    if not found.projects and not found.secrets:
        return check.Report(reason="no hosted database or file store is named in what the run holds")
    known = Knowledge(args.roles, _CaptureOwnership(list(args.roles or ())).owns, run_id=ctx.run_id)
    known.learn(exchanges, getattr(rc, "identity_probes", None) or ())
    known.complete()
    names = [{"name": r.principal_id()} for r in args.roles or ()]
    return await check.check_projects(
        ctx, found, known, shared_projects=factory.build(check.LEG).shared_projects,
        ledger_for=lambda origin: load_ownership(ctx.config, origin, names), case_for=case_for)

