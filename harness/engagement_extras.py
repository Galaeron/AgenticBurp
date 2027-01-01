"""The engagement's one run of the checks that look past the application: open ports and
services (service_exposure), leaked keys (leaked_key), settings of a cloud account
(setting_audit), names seen from outside (outside_names) and applications with a language model (ai_applications_run). Each is off as shipped; switched off, nothing is read and nothing sent.

`run` returns {check: (report, [(finding, result or None, exchange)])} of those that are on.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from harness import ai_applications_run, config_model, outside_names
from harness.engagement_terms import EngagementTerms
from harness.models import HttpExchange
from harness.outside_tools.stage import as_exchanges
from harness.setting_audits import contract as audits
from harness.validators import leaked_key_validator as keys
from harness.validators import service_exposure_validator as services


def _hosts(base_url: str, exchanges: list[HttpExchange], ctx: Any) -> list[str]:
    """The target's host, then the captured ones in scope."""
    named = [urlsplit(url).hostname or "" for url in (base_url, *(x.url for x in exchanges if ctx.scope.in_scope(x.url)))]
    return [host for host in dict.fromkeys(named) if host]


async def run(args, captured, case_for) -> dict[str, tuple[dict, list]]:
    """`case_for(class, exchange)` is the case a check's sends belong to."""
    from harness.validators.factory import ValidatorFactory
    ctx = args.run_context
    if ctx is None:
        return {}
    factory = ValidatorFactory(ctx.config)
    out: dict[str, tuple[dict, list]] = {}
    on = [leg for leg in (services.LEG, keys.LEG) if factory.enabled(leg)]
    names = config_model.section_of(ctx.config, "outside_names")
    talking = ai_applications_run.on(factory)
    exchanges = as_exchanges(captured) if on or talking or names.enabled else []
    for leg in on:
        if not ctx.gate.config.active_enabled:
            out[leg] = ({"reason": "not run: validators.active_enabled is off; nothing was sent"}, [])
            continue
        check = factory.build(leg)
        if leg == services.LEG:
            hosts = await services.scan(ctx, _hosts(args.base_url, exchanges, ctx), check.limits,
                                        lambda x: case_for(services.FINDING_CLASS, x),
                                        tuple(outside_names.asked_domains(urlsplit(args.base_url).hostname or "", ctx.scope.allowed_hosts))
                                        if check.limits.infrastructure.enabled else ())
            problem = check.limits.infrastructure.advisories.problem
            out[leg] = {"hosts": [h.to_dict() for h in hosts], **({"advisory_file": problem} if problem else {})}, list(services.finding_records(hosts))
        else:
            found = await keys.check_keys(ctx, [x for x in exchanges if ctx.scope.in_scope(x.url)],
                                          EngagementTerms.from_config(ctx.config).key_issuers,
                                          lookups=external_lookups(ctx), max_keys=check.max_keys,
                                          pause_seconds=check.pause_seconds, case_for=lambda x: case_for(keys.FINDING_CLASS, x))
            out[leg] = {"keys": [k.to_dict() for k in found]}, list(keys.finding_records(found))
    if factory.enabled(audits.LEG):
        from harness.setting_audits import run as audit_round
        if ctx.gate.config.active_enabled:
            done = await audit_round.run(ctx, config_model.section_of(ctx.config, "validators").setting_audit,
                                         config_model.section_of(ctx.config, "outside_tools"), case_for)
            out[audits.LEG] = {"audits": [r.to_dict() for r in done]}, list(audits.finding_records(done))
        else:
            out[audits.LEG] = {"reason": "not run: validators.active_enabled is off; nothing was asked"}, []
    if names.enabled:
        report = outside_names.Report(reason="not run: validators.active_enabled is off; nothing was sent") \
            if not ctx.gate.config.active_enabled else \
            await outside_names.run(ctx, args.base_url, exchanges, names, lookups=external_lookups(ctx))
        out[outside_names.LEG] = report.to_dict(), list(outside_names.finding_records(report, args.base_url))
    if talking:
        out[ai_applications_run.LEG] = ({"reason": "not run: validators.active_enabled is off; nothing was sent"}, []) \
            if not ctx.gate.config.active_enabled else await ai_applications_run.run(ctx, factory, exchanges, case_for)
    return out


def external_lookups(ctx: Any) -> bool:
    return config_model.section_of(ctx.config, "privacy").external_lookups is True
