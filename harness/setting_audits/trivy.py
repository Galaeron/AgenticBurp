"""Trivy, run in a container for its opinion of a cluster's settings. Its report is leads.

It is given a kubeconfig without a login, whose server is `ways.KubernetesRelay`. Of its many
kinds of work only the reading of settings is switched on: no pod of its own on the nodes, no
image is fetched, nothing is downloaded.
"""
from __future__ import annotations

import json
import re

from harness.outside_tools import contract as tools
from harness.setting_audits import kubernetes as own
from harness.setting_audits.contract import AuditReport, ToolLead, plain
from harness.setting_audits.prowler import _ACCOUNT_FILE, Launch

NAME = "trivy"
_CHECK = re.compile(r"(?:AVD-)?(KSV)-?(\d{4,5})\Z")
# Roles every cluster is made with, and its own namespaces.
_BUILT_IN = re.compile(r"(?:ClusterRole(?:Binding)?/(?:system:.*|cluster-admin|admin|edit|view)|kube-(?:system|public|node-lease)/.*)\Z")
_SAME = {"0017": own.PRIVILEGED.name, "0023": own.HOST_FOLDER.name}


def launch(address: str) -> Launch:
    config = {"apiVersion": "v1", "kind": "Config", "current-context": "c", "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
              "clusters": [{"name": "c", "cluster": {"server": address}}], "users": [{"name": "u", "user": {}}]}
    return Launch(["k8s", "--kubeconfig", _ACCOUNT_FILE, "--scanners", "misconfig", "--report", "all", "--disable-node-collector",
                   "--skip-check-update", "--severity", "HIGH,CRITICAL", "--format", "json", "--output", "/tmp/out/report.json",
                   "--cache-dir", "/tmp/cache", "--disable-telemetry", "--skip-version-check", "--no-progress", "--qps", "5",
                   "--burst", "5"], {}, json.dumps(config))


def leads(text: str, kind: str, name: str, report: AuditReport, *, limit: int) -> None:
    """The failed checks of a report, by the check's number and the resource's name alone."""
    value = tools.json_report(text)
    if not isinstance(value, dict) or not isinstance(value.get("Resources"), list):
        raise tools.ReportUnreadable("the report names no resources")
    unknown = built_in = 0
    for item in value["Resources"][:tools.MAX_REPORT_ROWS]:
        if not isinstance(item, dict):
            continue
        where = plain("/".join(tools.text_of(item, k) for k in ("Namespace", "Kind", "Name") if tools.text_of(item, k)))
        for result in item.get("Results") or ():
            for row in (result.get("Misconfigurations") or ()) if isinstance(result, dict) else ():
                if tools.text_of(row, "Status") not in ("FAIL", ""):
                    continue
                found = _CHECK.match(tools.text_of(row, "ID"))
                if found is None or not where:
                    unknown += 1
                    continue
                if _BUILT_IN.match(where):
                    built_in += 1
                    continue
                severity = tools.text_of(row, "Severity").lower()
                lead = ToolLead(NAME, f"KSV-{found.group(2)}", where, severity if severity in tools.SEVERITIES else "low",
                                _SAME.get(found.group(2), ""))
                if lead not in report.leads:
                    report.leads.append(lead)
    report.leads.sort(key=lambda x: -tools.SEVERITIES.index(x.severity))
    report.tool.update(claims_of_other_checks=unknown, claims_about_the_cluster_itself=built_in,
                       leads_past_the_limit=max(0, len(report.leads) - limit))
    del report.leads[limit:]
