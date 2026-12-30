"""Prowler, run in a container for its opinion of the audited account. Its report is leads.

The checks are pinned here, not chosen by the tool: each reads settings, none fixes, sends its
results anywhere or loads code. For AWS the container holds made-up keys and its requests are
read and signed by `ways.AwsRelay`. For Azure and Google Cloud its traffic is TLS of its own:
the account reaches the container on its standard input, which tools/audit_entry.py writes to a
file in memory, never as an argument, and the connections go through `ways.ProviderTunnel`.
"""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from harness import tool_runner, tool_runner_sandbox
from harness.outside_tools import contract as tools
from harness.setting_audits import azure, gcp, rules
from harness.setting_audits.contract import AuditReport, ToolLead, plain
from harness.setting_audits.ways import AwsRelay, ProviderTunnel, Relay
from harness.tool_tunnel import ToolTunnel

NAME = "prowler"
CATEGORY = "setting_audit"
MAX_REPORT_BYTES = 32 * 1024 * 1024
_PORT_22 = "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
# check: the harness's own rule on the same subject, or "".
CHECKS: dict[str, dict[str, str]] = {
    "aws": {
        "iam_root_mfa_enabled": rules.SECOND_FACTOR.name, "iam_administrator_access_with_mfa": rules.SECOND_FACTOR.name,
        "iam_user_mfa_enabled_console_access": "", "iam_no_root_access_key": "",
        "iam_rotate_access_key_90_days": "", "iam_policy_allows_privilege_escalation": "",
        "iam_inline_policy_allows_privilege_escalation": "", "iam_role_github_oidc_trust_subject_restricted": "",
        "ec2_ebs_public_snapshot": rules.SHARED_COPY.name, "ec2_ami_public": "", "ec2_instance_imdsv2_enabled": rules.METADATA_V1.name,
        _PORT_22: rules.ADMIN_PORT.name, _PORT_22[:-2] + "3389": rules.ADMIN_PORT.name,
        "ec2_ebs_default_encryption": "", "rds_snapshots_public_access": rules.SHARED_COPY.name, "rds_instance_no_public_access": "",
        "cloudtrail_multi_region_enabled": rules.AUDIT_LOG.name, "cloudtrail_log_file_validation_enabled": "",
        "kms_key_not_publicly_accessible": "", "sqs_queues_not_publicly_accessible": "", "sns_topics_not_publicly_accessible": "",
        "guardduty_is_enabled": ""},
    "azure": {
        "storage_blob_public_access_level_is_disabled": "", "network_ssh_internet_access_restricted": rules.ADMIN_PORT.name,
        "network_rdp_internet_access_restricted": rules.ADMIN_PORT.name, "monitor_diagnostic_settings_exists": rules.AUDIT_LOG.name,
        "sqlserver_auditing_enabled": "", "aks_clusters_public_access_disabled": "", "app_function_not_publicly_accessible": ""},
    "gcp": {
        "cloudstorage_bucket_public_access": rules.OPEN_STORAGE.name, "compute_image_not_publicly_shared": rules.SHARED_COPY.name,
        "compute_firewall_ssh_access_from_the_internet_allowed": rules.ADMIN_PORT.name,
        "compute_firewall_rdp_access_from_the_internet_allowed": rules.ADMIN_PORT.name,
        "iam_sa_no_administrative_privileges": "", "iam_sa_user_managed_key_rotate_90_days": "", "iam_audit_logs_enabled": "",
        "bigquery_dataset_public_access": "", "cloudsql_instance_public_access": ""}}
_AZURE_HOSTS = azure.HOSTS
_GCP_HOSTS = (*gcp.HOSTS, "serviceusage.googleapis.com", "bigquery.googleapis.com", "sqladmin.googleapis.com")
_ACCOUNT_FILE = "/run/account/account"


@dataclass(frozen=True)
class Launch:
    """What one run is given: its command line (nothing secret), and its input (the account)."""
    arguments: list[str]
    environment: dict[str, str]
    account_file: str = ""

    def stdin(self) -> bytes:
        return json.dumps({"environment": self.environment, "account": self.account_file}).encode()

    def __repr__(self) -> str:
        return f"Launch({self.arguments!r})"


def _arguments(kind: str, *own: str) -> list[str]:
    return [kind, *own, "-c", *CHECKS[kind], "--status", "FAIL", "-M", "json-ocsf", "-o", "/tmp/out", "-F", "report", "-b",
            "--no-color", "--ignore-exit-code-3"]


def aws_launch(relay: AwsRelay, address: str, regions: tuple[str, ...]) -> Launch:
    return Launch(_arguments("aws", "-f", *regions), {
        "AWS_ENDPOINT_URL": address, "AWS_ACCESS_KEY_ID": relay.given.access, "AWS_SECRET_ACCESS_KEY": relay.given.secret,
        "AWS_DEFAULT_REGION": regions[0], "AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1"})


def azure_launch(account: azure.Secret, subscription: str) -> Launch:
    return Launch(_arguments("azure", "--sp-env-auth", "--subscription-id", subscription), {
        "AZURE_CLIENT_ID": account.client, "AZURE_TENANT_ID": account.tenant, "AZURE_CLIENT_SECRET": account.secret})


def gcp_launch(text: str, project: str) -> Launch:
    return Launch(_arguments("gcp", "--credentials-file", _ACCOUNT_FILE, "--project-id", project, "--skip-api-check"), {}, text)


def leads(text: str, kind: str, name: str, report: AuditReport, *, limit: int) -> None:
    """The failed checks of a report, for this account and of the pinned list alone. Its texts are
    data of a program that repeats what the account holds: only names are kept."""
    rows = tools.json_report(text)
    if not isinstance(rows, list):
        raise tools.ReportUnreadable("the report is not a list of results")
    others = unknown = 0
    for row in rows[:tools.MAX_REPORT_ROWS]:
        if tools.text_of(row, "status_code") != "FAIL":
            continue
        account = (row.get("cloud") or {}).get("account") if isinstance(row.get("cloud"), dict) else None
        check = tools.text_of(row.get("metadata"), "event_code")
        if tools.text_of(account, "uid").lower() != name:
            others += 1
            continue
        if check not in CHECKS[kind]:
            unknown += 1
            continue
        held = row.get("resources")
        first = held[0] if isinstance(held, list) and held else None
        severity = tools.text_of(row, "severity").lower()
        lead = ToolLead(NAME, check, plain(tools.text_of(first, "uid") or tools.text_of(first, "name") or name),
                        severity if severity in tools.SEVERITIES else "low", CHECKS[kind][check])
        if lead not in report.leads:
            report.leads.append(lead)
    report.leads.sort(key=lambda x: -tools.SEVERITIES.index(x.severity))
    report.tool.update(claims_about_other_accounts=others, claims_of_other_checks=unknown,
                       leads_past_the_limit=max(0, len(report.leads) - limit))
    del report.leads[limit:]


def pinned_image(image: str, tool: str = NAME) -> tuple[str | None, str]:
    from harness import ffuf_runner
    usable, reason = tool_runner.available()
    if not usable:
        return None, reason
    pinned, reason = ffuf_runner.pin_image(image)
    if pinned is not None:
        tool_runner_sandbox.remember_image(pinned, tool)
    return pinned, reason


async def _launch(image: str, way: Relay | ToolTunnel, launch: Launch, hosts: tuple[str, ...], run: Any, *, seconds: int,
                  receipt: dict) -> tuple[int, str, str]:
    """Start the container and wait for it; the seam a test replaces."""
    alias, port = tool_runner._HOST_ALIAS, way.port or 0
    if hosts:
        egress = tool_runner.EgressPolicy(allowed_hosts=hosts, always_proxied=True, chain=(alias, port),
                                          destinations=tuple((host, 443) for host in hosts))
    else:
        egress = tool_runner.EgressPolicy(allowed_hosts=(alias,), always_proxied=True, destinations=((alias, port),))
    broker = tool_runner.ToolBroker(image=image, timeout=float(seconds), max_output=MAX_REPORT_BYTES, egress=egress,
                                    enforce_egress=True, require_digest=True, category=CATEGORY, phase="scanning")
    return await tool_runner.call_cancellable(
        broker.run, launch.arguments, receipt=receipt, stdin=launch.stdin(),
        cancel=lambda: run.cancel.cancelled or way.stop_requested)


async def run_tool(kind: str, name: str, report: AuditReport, run: Any, section: Any, *, way: Relay | ToolTunnel,
                   launch: Callable[[], Launch], hosts: tuple[str, ...], limit: int, tool: str = NAME,
                   read: Callable[..., None] = leads) -> None:
    """One run of a tool over the account of `report`; what came of it stands in `report.tool`."""
    said = report.tool
    said.update(name=tool, image=section.image, status="not_run", reason="")
    pinned, said["reason"] = pinned_image(section.image, tool)
    if pinned is None:
        return
    said["reason"] = ""
    receipt: dict = {}
    text = ended = ""
    try:
        async with way:
            code, text, _err = await _launch(pinned, way, launch(), hosts, run, seconds=section.max_seconds, receipt=receipt)
    except tool_runner.ToolCleanupFailed:
        raise       # a container that may still run is no ordinary failure
    except subprocess.TimeoutExpired:
        ended = f"its {section.max_seconds} seconds were over"
    except tool_runner.ToolRunCancelled:
        ended = "the run stopped it"
    except Exception as exc:  # boundary: the tool did not run; its report says why
        said["reason"] = f"not launched ({type(exc).__name__})"
        return
    said.update(requests=way.forwarded, refused=dict(way.refused))
    foreign = (receipt.get("egress_proxy") or {}).get("foreign") or way.foreign
    ended = ("it asked for an address that is not the provider's: " + ", ".join(foreign) if foreign else way.stop_reason) or ended
    if ended or not text.strip() or receipt.get("stdout_dropped"):
        said.update(status="stopped", reason=ended or ("its report is over the size limit" if text.strip() else "it wrote no report"))
        return
    try:
        read(text, kind, name, report, limit=limit)
        said["status"] = "ran"
    except tools.ReportUnreadable as exc:
        said.update(status="unreadable", reason=str(exc))


def way_for(kind: str, run: Any, max_requests: int) -> tuple[ToolTunnel, tuple[str, ...]]:
    hosts = _AZURE_HOSTS if kind == "azure" else _GCP_HOSTS
    return ProviderTunnel(run, hosts, max_connections=max_requests), hosts
