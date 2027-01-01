"""The engagement's one round of setting audits (`validators.setting_audit`, off as shipped)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import tool_runner
from harness.engagement_terms import EngagementTerms
from harness.models import HttpExchange
from harness.setting_audits import aws, azure, docker_engine, gcp, kubernetes, prowler, trivy
from harness.setting_audits.calls import Caller
from harness.setting_audits.contract import (FINDING_CLASS, MAX_READINGS, AccountUnusable, AuditReport, Confirmed, NotRead,
                                             Provider, Stopped, account_text, plain)
from harness.setting_audits.ways import AwsRelay, KubernetesRelay

KINDS = ("aws", "azure", "gcp", "entra", "kubernetes", "docker")


@dataclass
class _Audit:
    ctx: Any
    section: Any                    # validators.setting_audit
    tools: Any                      # outside_tools
    kind: str
    name: str
    case: str
    text: str                       # the account; never kept past the audit

    def caller(self, serves, reads, **more) -> Caller:
        return Caller(self.ctx, self.case, serves, reads, self.section.max_requests, self.section.pause_seconds, **more)

    def provider(self) -> Provider:
        if self.kind == "aws":
            keys = aws.keys_of(self.text)
            regions = tuple(self.section.aws.regions)
            return aws.Aws(self.caller(aws.serves(self.name), aws.reads), keys, self.name, regions).provider()
        if self.kind == "gcp":
            return gcp.Gcp(self.caller(lambda h: h in gcp.HOSTS, gcp.reads), gcp.key_of(self.text), self.name).provider()
        if self.kind == "docker":
            return docker_engine.Docker(self.caller(lambda h: h == "docker.invalid", docker_engine.reads, socket_path=self.name),
                                        self.name).provider()
        if self.kind == "kubernetes":
            cluster = kubernetes.cluster_of(self.text)
            if cluster.server != self.name:
                raise AccountUnusable(f"the login belongs to {cluster.server}, not to {self.name}; nothing was read")
            calls = self.caller(lambda h: h == urlsplit(self.name).netloc, kubernetes.reads, verify=cluster.context())
            return kubernetes.Kubernetes(calls, cluster).provider(urlsplit(self.name).netloc)
        calls = self.caller(lambda h: h in azure.HOSTS, azure.reads)
        account = azure.secret_of(self.text)
        if self.kind == "azure":
            return azure.Azure(calls, account, azure.MANAGEMENT, subscription=self.name).provider()
        return azure.Entra(calls, account, azure.GRAPH, tenant=self.name).provider()

    async def tool(self, provider: Provider, report: AuditReport) -> None:
        if self.kind == "kubernetes":
            await self.trivy(provider, report)
            return
        own = self.tools.prowler
        if not (self.tools.enabled and own.enabled and self.kind in prowler.CHECKS):
            return
        if self.kind == "aws":
            held: aws.Aws = provider.identity.__self__     # type: ignore[attr-defined]
            regions = held.regions or ("us-east-1",)
            calls = Caller(self.ctx, self.case, AwsRelay.serves(regions), lambda m, u, b: True, own.max_requests, 0.0)
            relay = AwsRelay(calls, held.keys, regions)
            await prowler.run_tool("aws", self.name, report, self.ctx, own, way=relay, hosts=(), limit=self.tools.max_leads,
                                   launch=lambda: prowler.aws_launch(relay, f"http://{tool_runner._HOST_ALIAS}:{relay.port}", regions))
            return
        way, hosts = prowler.way_for(self.kind, self.ctx, own.max_requests)
        launch = (lambda: prowler.azure_launch(azure.secret_of(self.text), self.name)) if self.kind == "azure" \
            else (lambda: prowler.gcp_launch(self.text, self.name))
        await prowler.run_tool(self.kind, self.name, report, self.ctx, own, way=way, hosts=hosts, limit=self.tools.max_leads,
                               launch=launch)


    async def trivy(self, provider: Provider, report: AuditReport) -> None:
        own = self.tools.trivy
        if not (self.tools.enabled and own.enabled):
            return
        held: kubernetes.Kubernetes = provider.identity.__self__     # type: ignore[attr-defined]
        calls = Caller(self.ctx, self.case, held.calls.serves, kubernetes.reads, own.max_requests, 0.0, verify=held.calls.verify)
        relay = KubernetesRelay(calls, held.cluster)
        await prowler.run_tool("kubernetes", self.name, report, self.ctx, own, way=relay, hosts=(), limit=self.tools.max_leads,
                               launch=lambda: trivy.launch(f"http://{tool_runner._HOST_ALIAS}:{relay.port}"), tool=trivy.NAME,
                               read=trivy.leads)


async def audit(provider: Provider, report: AuditReport, *, allow_writing: bool) -> bool:
    """Read the account into `report`. False when nothing more may be asked with this login."""
    calls, shown = provider.calls, f"https://{provider.host}/"
    belongs = await provider.identity()
    if belongs != provider.name:
        report.reason = f"the login belongs to {plain(belongs, 80) or 'an account it does not name'}, not to {provider.name}; nothing was read"
        return False
    writes = await provider.writes()
    if writes is None or writes:
        what = "what this account may change could not be read" if writes is None else \
            f"this account can write: {', '.join(plain(w, 80) for w in writes[:8])}" + (" and more" if len(writes) > 8 else "")
        report.warnings.append(what)
        if not allow_writing:
            report.reason = f"{what}. Use one that only reads, or set allow_writing_account; no setting was read"
            return False
    if not await provider.control():
        report.reason = "the interface did not refuse a made-up login; nothing is concluded"
        return False
    refused = calls.keep(shown, provider.asked_wrong, "refused")
    report.status = "read"
    for rule, read in provider.reads:
        try:
            first = await read()
            again = {(r.resource, r.setting): r for r in await read()} if any(not r.by_design for r in first) else {}
            report.rules[rule.name] = "read"
        except Stopped:
            raise
        except NotRead as exc:
            report.rules[rule.name] = f"could not test: {exc}"
            continue
        for reading in first:
            clean = type(reading)(rule, plain(reading.resource), plain(reading.setting), plain(reading.by_design))
            if len(report.confirmed) + len(report.observed) >= MAX_READINGS:
                report.not_kept += 1
            elif reading.by_design:
                report.observed.append(clean)
            elif (second := again.get((reading.resource, reading.setting))) is not None and not second.by_design:
                asked = f"{rule.name} of {clean.resource}"
                report.confirmed.append(Confirmed(clean, (calls.keep(shown, asked, clean.setting),
                                                          calls.keep(shown, asked, clean.setting), refused)))
            else:
                report.not_read[f"{rule.name} {clean.resource}"] = "the second read said something else"
    return True


async def _one(work: _Audit, report: AuditReport, allow_writing: bool) -> None:
    provider = None
    try:
        provider = work.provider()
        report.host, report.asked_wrong = provider.host, provider.asked_wrong
        if await audit(provider, report, allow_writing=allow_writing):
            report.not_read.update(provider.skipped)
            await work.tool(provider, report)
    except Stopped as exc:
        report.status, report.reason = "stopped" if report.status == "read" else "not_run", str(exc)
    except (NotRead, AccountUnusable) as exc:
        report.reason = str(exc)
    if provider is not None:
        report.requests = provider.calls.used
        report.not_read.update(provider.skipped)


async def run(ctx: Any, section: Any, tools: Any, case_for: Callable[[str, HttpExchange], str]) -> list[AuditReport]:
    """An audit of each named account whose kind is switched on."""
    terms = EngagementTerms.from_config(ctx.config)
    reports = []
    for kind in KINDS:
        own = getattr(section, kind)
        if not own.enabled:
            continue
        names = [name for named, name in terms.audit_targets if named == kind]
        if not names:
            reports.append(AuditReport(kind, "", reason=f"engagement_terms.audit_targets names no {kind}"))
        try:
            text = account_text(own.account_file, own.account_env) if names and kind != "docker" else ""
        except AccountUnusable as exc:
            reports += [AuditReport(kind, name, reason=str(exc)) for name in names]
            continue
        for name in names:
            report = AuditReport(kind, name)
            reports.append(report)
            case = case_for(FINDING_CLASS, HttpExchange(url=f"https://{kind}.setting-audit.invalid/{name}", method="GET"))
            await _one(_Audit(ctx, section, tools, kind, name, case, text), report, own.allow_writing_account)
    return reports
