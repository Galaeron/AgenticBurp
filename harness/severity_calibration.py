"""Severity calibration and CVSS report metadata (cvss-calibration-20261130).

Strix's severity-calibration rubric, made deterministic and applied to CONFIRMED findings
at report and export time only:

  1. The calibrated label is the CVSS band of the proof vector (cvss_profiles.derive).
  2. Rubric caps: the classes and proof facts that are "usually not High" never exceed
     their cap (an open redirect with no token leak, missing headers or cookie flags,
     self-XSS, enumeration only, a session weakness that needs a victim's secret, a
     finding that already needs a privileged identity, ...).
  3. High or Critical needs a held control (true of every confirmed finding) AND an impact
     fact the leg recorded; without one the label drops a level, with the reason.
  4. Downgrade, don't delete: nothing is dropped and the original label is kept (`from`).

The label a model or seed set is only the `from` side: it never feeds a metric or the
calibrated label (c1). Candidates are not calibrated; their vector is labelled "if
confirmed". What this module computes is written only to the Markdown report, the issue
export, the SARIF export and the job result. It never writes a Finding or a store row, so
the in-run severity that risk_allocator, task_graph, plan_dispatch, resource_governor and
leads read is unchanged (test_severity_calibration proves it).

Config (`reporting.*`): `cvss` (shipped true) adds the vector, score and per-metric basis
and SARIF `security-severity`; `severity_calibration` (shipped false) makes the report and
exports show the calibrated label and SARIF `level` follow it. With calibration off the
report still shows the CVSS band beside the label. `privileged_principals` names run
identities whose proofs score PR:H. A key the config does not set (or no config at all)
takes its shipped value (SHIPPED, which test_severity_calibration checks against
config.yaml), so omitting the config gives the same export as the shipped config.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from harness import cvss_profiles

_ORDER = ("info", "low", "medium", "high", "critical")
_RANK = {label: n for n, label in enumerate(_ORDER)}
_SESSION_SECRET_CLASSES = frozenset({"session_timeout", "session_expiry",
                                     "session_after_password_change"})
_HEADER_CLASSES = frozenset({"missing_headers", "csp", "crypto"})

# SARIF security-severity when no proof vector decides it (a candidate, or a class with no
# profile): a point inside each GitHub code-scanning band for the label.
SECURITY_SEVERITY_BY_LABEL = {"critical": "9.0", "high": "7.5", "medium": "5.0",
                              "low": "2.5", "info": "0.0"}


# The shipped reporting.* values (harness/config.yaml).
SHIPPED = {"cvss": True, "severity_calibration": False}


@dataclass(frozen=True)
class Options:
    cvss: bool = False
    calibrate: bool = False
    privileged: frozenset = field(default_factory=frozenset)

    @property
    def active(self) -> bool:
        return self.cvss or self.calibrate


def _stored_privileged_identities() -> frozenset:
    """Names and ids of stored identities (POST /identities) whose role is privileged
    (principals.TRUST_BY_ROLE >= 3). Best effort: no store means none."""
    try:
        from harness import store
        from harness.principals import TRUST_BY_ROLE
        rows = store.list_identities()
    except Exception:  # boundary: no readable store names no privileged identity
        return frozenset()
    out: set = set()
    for row in rows:
        if TRUST_BY_ROLE.get(str(row.get("role") or "").lower(), 1) >= 3:
            out.update(v for v in (row.get("id"), row.get("name")) if v)
    return frozenset(out)


def options_from_config(config) -> Options | None:
    """The reporting options of an effective config (typed settings, a LoadedConfig, a
    config dict merged over config.yaml's values, or None: the shipped values)."""
    from harness import config_model
    reporting = config_model.section_of(config, "reporting")
    options = Options(cvss=reporting.cvss, calibrate=reporting.severity_calibration)
    if not options.active:
        return options
    configured = frozenset(str(p) for p in reporting.privileged_principals or [])
    return Options(options.cvss, options.calibrate, configured | _stored_privileged_identities())


def _label(value) -> str:
    value = str(value or "info").lower()
    return value if value in _RANK else "info"


def _cap(derived: cvss_profiles.Derived) -> tuple[str, str] | None:
    """(cap label, reason) of the rubric's "usually not High" list, or None."""
    facts, cls = set(derived.facts), derived.cls
    caps = []
    if cls == "open_redirect" and "redirect_token_leak" not in facts:
        caps.append(("low", "rubric cap: an open redirect with no token leak"))
    if cls in _HEADER_CLASSES:
        caps.append(("low", "rubric cap: missing headers, CSP, framing or cookie flags"))
    if "self_xss" in facts:
        caps.append(("low", "rubric cap: self-XSS"))
    if "username_enumeration" in facts and not derived.impact_facts:
        caps.append(("low", "rubric cap: enumeration only"))
    if cls == "rate_limit" and not derived.impact_facts:
        caps.append(("low", "rubric cap: no attempt limit, with no impact shown"))
    if cls == "info_disclosure" and facts == {"verbose_error"}:
        caps.append(("low", "rubric cap: a verbose error only"))
    if cls in _SESSION_SECRET_CLASSES:
        caps.append(("medium", "rubric cap: a session weakness that needs the victim's token"))
    if derived.vector is not None and derived.vector.PR == "H":
        caps.append(("medium", "rubric cap: the proof already needed a privileged identity"))
    return min(caps, key=lambda c: _RANK[c[0]]) if caps else None


def _below_default_reasons(derived: cvss_profiles.Derived) -> list[str]:
    """Why the proof vector's impact sits below the class default, in fact labels."""
    profile = cvss_profiles.profile_for(derived.cls, derived.facts)
    reasons: list[str] = []
    if profile is None or derived.vector is None:
        return reasons
    rank = {"N": 0, "L": 1, "H": 2}
    for metric in "CIA":
        if rank[getattr(derived.vector, metric)] < rank[getattr(profile, metric.lower())]:
            basis = derived.basis.get(metric, "")
            text = (cvss_profiles.fact_label(basis[len("proof:"):])
                    if basis.startswith("proof:") and not basis.startswith("proof:confirmed")
                    else "no impact fact recorded")
            if text not in reasons:
                reasons.append(text)
    facts = [r for r in reasons if r != "no impact fact recorded"]
    return facts or reasons


def calibrate(row: dict, *, confirmed: bool, privileged: frozenset = frozenset(),
              label=None) -> dict | None:
    """The calibration of one finding row ({from, to, reasons, vector, score}), or None for
    a candidate (candidates are not calibrated). `label` is the label to calibrate (the
    row's severity when omitted); it only fills `from`."""
    if not confirmed:
        return None
    original = _label(row.get("severity") if label is None else label)
    derived = cvss_profiles.derive(row, confirmed=True, privileged=privileged)
    if derived.vector is None:
        return {"from": original, "to": original, "reasons": [
            f"no CVSS profile for this class ({derived.reason}); label kept"],
            "vector": None, "score": None}
    to, reasons = str(derived.band), []
    if to != original:
        reasons.extend(_below_default_reasons(derived) if _RANK[to] < _RANK[original] else [])
        reasons.append(f"CVSS band of the proof vector ({derived.score})")
    cap = _cap(derived)
    if cap and _RANK[to] > _RANK[cap[0]]:
        to = cap[0]
        reasons.append(cap[1])
    if _RANK[to] >= _RANK["high"] and not derived.impact_facts:
        to = _ORDER[_RANK[to] - 1]
        reasons.append("High or Critical needs an impact fact; the leg recorded none")
    return {"from": original, "to": to, "reasons": reasons,
            "vector": derived.vector.string, "score": derived.score}


def cvss_fields(row: dict, *, confirmed: bool, options: Options) -> dict:
    """The CVSS export fields of one row: {"cvss": {...}} or {"cvss": None, "cvss_reason"}."""
    derived = cvss_profiles.derive(row, confirmed=confirmed, privileged=options.privileged)
    if derived.vector is None:
        return {"cvss": None, "cvss_reason": derived.reason}
    return {"cvss": derived.as_dict()}


def export_fields(best: dict, export: dict, options: Options | None) -> dict:
    """The fields an issue export gains (issues.export_issue's dict `export`, its best
    member `best`). Empty when the options are off. The export's `severity` is never
    changed: `calibration` and `calibrated_severity` sit beside it."""
    if options is None or not options.active:
        return {}
    confirmed = bool(export.get("confirmed"))
    out: dict = {}
    if options.cvss:
        out.update(cvss_fields(best, confirmed=confirmed, options=options))
    result = calibrate(best, confirmed=confirmed and options.calibrate,
                       privileged=options.privileged, label=export.get("severity"))
    if result is not None:
        out["calibration"] = result
        out["calibrated_severity"] = result["to"]
    from harness import security
    return security.sanitize_data(out)


def calibration_line(result: dict) -> str:
    """"High → Medium: one other-owner record read" (or "High (unchanged)")."""
    head = f"{result['from'].capitalize()} → {result['to'].capitalize()}"
    if result["from"] == result["to"]:
        return f"{result['to'].capitalize()} (unchanged" + (
            ": " + "; ".join(result["reasons"]) if result["reasons"] else " by the proof") + ")"
    return head + (": " + "; ".join(result["reasons"]) if result["reasons"] else "")


def _basis_text(basis: dict) -> str:
    return "; ".join(f"{m} {v}" for m, v in basis.items())


def report_lines(row: dict, options: Options | None) -> list[str]:
    """The Markdown lines of one rendered finding (report_generator._render_finding)."""
    if options is None or not options.active:
        return []
    confirmed = bool(row.get("confirmed")) and not row.get("tool_reported")
    derived = cvss_profiles.derive(row, confirmed=confirmed, privileged=options.privileged)
    lines = []
    if options.cvss:
        if derived.vector is None:
            lines.append(f"**CVSS 3.1:** none ({derived.reason})")
        else:
            title = "CVSS 3.1" if confirmed else "CVSS 3.1 if confirmed (class defaults)"
            lines.append(f"**{title}:** {derived.score} ({derived.band}) `{derived.vector.string}`")
            lines.append(f"_CVSS basis: {_basis_text(derived.basis)}_")
    if not confirmed:
        return lines
    result = calibrate(row, confirmed=options.calibrate, privileged=options.privileged)
    if result is not None:
        lines.append(f"**Calibrated severity:** {calibration_line(result)}")
    elif derived.vector is not None:
        lines.append(f"**CVSS band:** {derived.band} beside the label "
                     f"{_label(row.get('severity'))} (severity calibration is off)")
    return lines


def security_severity(export: dict) -> str | None:
    """SARIF `security-severity` of an issue export: the proof vector's score when
    confirmed, else the label map (calibrated label when calibration ran). None when the
    export carries no CVSS fields (reporting.cvss off)."""
    if "cvss" not in export:
        return None
    vector = export.get("cvss")
    if export.get("confirmed") and vector and vector.get("kind") == "proof":
        return f"{float(vector['score']):.1f}"
    label = _label(export.get("calibrated_severity") or export.get("severity"))
    return SECURITY_SEVERITY_BY_LABEL[label]


def sarif_level_label(export: dict) -> str:
    """The label SARIF `level` follows: the calibrated label when calibration ran."""
    return _label(export.get("calibrated_severity") or export.get("severity"))


def job_summary(rows: list[dict], config: dict | None) -> dict | None:
    """The job result's `severity_calibration` block over this run's stored rows (the
    proof-resolved projection), or None when both options are off."""
    options = options_from_config(config)
    if options is None or not options.active:
        return None
    from harness.evidence import is_tool_reported
    items = []
    for row in rows:
        confirmed = bool(row.get("confirmed")) and row.get("proof_status") != "unavailable" \
            and not is_tool_reported(row)
        if not confirmed:
            continue
        item: dict = {"finding_id": row.get("finding_id") or row.get("fingerprint") or "",
                "vulnerability_class": cvss_profiles.harness_class(row),
                "severity": _label(row.get("severity"))}
        if options.cvss:
            item.update(cvss_fields(row, confirmed=True, options=options))
        if options.calibrate:
            item["calibration"] = calibrate(row, confirmed=True, privileged=options.privileged)
        items.append(item)
    changed = sum(1 for i in items if i.get("calibration")
                  and i["calibration"]["from"] != i["calibration"]["to"])
    return {"cvss": options.cvss, "severity_calibration": options.calibrate,
            "confirmed_findings": len(items), "recalibrated": changed, "findings": items}
