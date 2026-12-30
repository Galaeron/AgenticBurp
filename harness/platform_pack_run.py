"""The engagement's one run of the platform packs (validators/platform_packs_validator.py), on the tested
application's own origin. With the switch off, or no pack on, nothing is read and nothing sent."""
from __future__ import annotations

from urllib.parse import urlsplit

from harness.models import HttpExchange
from harness.validators import platform_packs_validator as check


async def run(args, captured, case_for, advisories=None) -> check.Report | None:
    from harness.validators.factory import ValidatorFactory
    ctx = args.run_context
    factory = ValidatorFactory(ctx.config if ctx is not None else None)
    if ctx is None or not factory.enabled(check.LEG):
        return None
    leg = factory.build(check.LEG)
    if not leg.packs:
        return check.Report(reason="not run: no pack is switched on (validators.platform_packs.packs); nothing was sent")
    if not ctx.gate.config.active_enabled:
        return check.Report(reason="not run: validators.active_enabled is off; nothing was sent")
    parts = urlsplit(args.base_url)
    exchanges = []
    for item in captured or ():
        try:
            exchanges.append(item if isinstance(item, HttpExchange) else HttpExchange(**item))
        except (TypeError, ValueError):
            continue
    return await check.check_origin(ctx, f"{parts.scheme}://{parts.netloc}", leg.packs, exchanges, leg.limits, case_for,
                                    advisories)
