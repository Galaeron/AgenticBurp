"""What a guardrail kept from being tested (G1, guardrail-visibility-20261202).

One vocabulary for "this check was not tested because a safety setting held it
back", shared by the producers (readiness in `ValidatorRegistry.capability_for_check`,
the safety gate's `AuthorizationDecision`, the run transport's refused outcome, a
leg's own refusal through `skip`) and the consumers (the coverage ledger rows and
their grouped summary, the run-start preflight, the run handoff, the Markdown
report section and lead text).

A guardrail-held check is NOT TESTED. It is never a negative, never a pass and
never evidence that the target is safe. Not a guardrail (kept as they are
elsewhere): not applicable, a missing capture or credentials, an adapter that is
missing, manual-only checks, and a budget the coverage drive's own scheduling
spent.

Pure: no I/O and no import of harness.validators (a leg's skip result for its own
refusal is validators.send_failures.guardrail_skip).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

__all__ = ["Guardrail", "CODES", "HEADING", "LOCAL_CONFIG", "make", "unlock_text", "writes_open",
           "from_readiness", "from_authorization", "from_outcome",
           "burst_clamped", "Groups", "group_rows", "preflight", "render_lines",
           "MUTATING_LEGS", "PARTIAL_WRITE_LEGS", "CEILING_LEGS", "BURST_LEGS", "OWNER_FLAGS",
           "CALLBACK_LEGS", "COLLAPSE_CHECKS", "checks_text", "XID_AUTO_ARM"]

HEADING = "Not tested because of guardrails (not a negative result)"
LOCAL_CONFIG = "harness/config.local.yaml"
HARD_MAX_CEILING = 20      # safety_gate.HARD_MAX_MUTATING_REQUESTS_PER_FINDING
_EXAMPLES = 5
# O1 (owner question 3): a group naming more checks than this renders as a count;
# the JSON (job result, handoff snapshot, ledger groups) keeps every name.
COLLAPSE_CHECKS = 10
# The switch that arms cross_identity automatically.
XID_AUTO_ARM = "validators.cross_identity.auto_arm"

# code -> (default setting, unlockable, consequence of allowing it)
CODES: dict[str, tuple[str, bool, str]] = {
    "active_disabled": ("validators.active_enabled", True,
                        "sends active probes (attack payloads) to the in-scope target"),
    "check_disabled": ("validators.{check}.enabled", True,
                       "registers this leg, which then sends its own probes to the target"),
    "mutating_replay_off": ("validators.allow_mutating_replay", True,
                            "sends writes (POST/PUT/PATCH/DELETE) to the target, restored "
                            "afterwards where the leg declares how"),
    "ceiling_missing": ("validators.mutating_ceiling_by_check.{check}", True,
                        "lets this check make the writes it needs on one finding"),
    "ceiling_too_low": ("validators.mutating_ceiling_by_check.{check}", True,
                        "lets this check make the writes it needs on one finding"),
    "ceiling_reached": ("validators.mutating_ceiling_by_check.{check}", True,
                        "lets this check make more writes on one finding (spent during the run)"),
    # The writes of all checks on one finding together (safety_gate's hard maximum).
    "finding_limit": ("", False, "20 writes for one finding, by all checks together, is the most the gate allows"),
    "callbacks_disabled": ("validators.oob_callbacks_enabled", True,
                           "opens a callback listener and sends probes that make the target "
                           "call it (blind detection)"),
    "burst_limit": ("validators.max_burst_size", True,
                    "sends concurrent copies of one request (a race burst)"),
    "owner_flag": ("", True, "settles an owner decision; read its config.yaml comment first"),
    "scope": ("validators.allowed_hosts", True,
              "lets the run contact this host (a scope change, not a toggle)"),
    "target_policy": ("transport.excluded_path_prefixes", True,
                      "lets the run send to a path the target request policy excludes"),
    "run_budget": ("runs.max_requests", True, "lets the run send more requests in total"),
    "destination_blocked": ("", False, "special-purpose addresses are never contacted"),
    "hard_deny": ("", False, "destructive payloads are never sent, whatever the configuration"),
    "policy_other": ("", False, "a fixed transport rule; no setting allows it"),
    # O1 (owner question 1): a session's credentials to an origin it was not registered for.
    "credential_policy": ("", False, "a session's credentials are only sent to the origins it "
                                     "was registered for"),
}

# Legs whose every case is a write (readiness needs validators.allow_mutating_replay).
MUTATING_LEGS = frozenset({
    "write_integrity", "client_trust", "business_flow", "prototype_pollution", "optimistic_lock",
    "uniqueness_race", "identity_drift", "one_time_credential", "saml_signature",
    "password_change_session", "prompt_canary", "assistant_instructions", "assistant_tools", "mcp_server", "oauth_flow", "reset_flow",
    "session_puzzling", "parallel_sessions", "computable_ids", "lookalike_name", "captcha_bypass", "passkey",
    "password_checks",
    "mail_header", "export_formula", "soap_action", "xml_value", "upload_two_kinds",
    "upload_photo", "upload_active", "upload_tools",
    "upload_settings", "upload_archive", "upload_race",
    "desync_http2", "desync_length", "request_capture"})
# Legs whose write cases (a POST/PUT capture, a stored payload) need it; reads still run.
PARTIAL_WRITE_LEGS = frozenset({
    "auth_sequence", "mail_command", "format_string", "code_eval", "argument_option", "page_directives", "query_injection", "inband_injection", "graphql", "nosql", "cross_identity", "stored_xss", "csrf", "file_upload", "sequence",
    "verb_tamper", "command_injection", "ssti", "xxe", "deserialization_oob",
    "jndi_injection", "type_confusion", "repeated_parameters", "parser_disagreement",
    "reach_metadata", "reach_services", "reach_protocols", "reach_filter", "stream_event"})
# leg -> (writes needed per finding, an explicit mutating_ceiling_by_check entry required).
# Kept equal to the legs' own constants by test_guardrails.
CEILING_LEGS: dict[str, tuple[int, bool]] = {
    "business_flow": (1, True), "uniqueness_race": (1, True), "one_time_credential": (1, True),
    "optimistic_lock": (3, True), "identity_drift": (2, True),
    "prototype_pollution": (5, False), "saml_signature": (4, False),
    "password_change_session": (2, False), "prompt_canary": (3, False),
    "assistant_instructions": (16, True), "assistant_tools": (15, True), "mcp_server": (20, True),
    "oauth_flow": (16, True), "reset_flow": (20, True), "session_puzzling": (15, True), "parallel_sessions": (2, True),
    "computable_ids": (6, True), "lookalike_name": (7, True), "captcha_bypass": (19, True), "passkey": (19, True),
    "password_checks": (9, True),
    "mail_header": (9, True), "export_formula": (20, True),
    "soap_action": (20, True), "xml_value": (16, True),
    "upload_two_kinds": (4, True),
    "upload_photo": (4, True), "upload_active": (12, True), "upload_tools": (4, True),
    "upload_settings": (14, True), "upload_archive": (16, True), "upload_race": (8, True),
    "desync_http2": (19, True), "desync_length": (20, True), "request_capture": (20, True)}
# Legs that race a burst of copies (validators.max_burst_size >= 2).
BURST_LEGS = frozenset({"race_condition", "toctou", "rate_limit", "uniqueness_race",
                        "one_time_credential"})
# Owner flags: leg -> (setting, what it decides).
OWNER_FLAGS = {"graphql_authz": ("validators.graphql_authz.query_as_read",
                                 "reads a query-only GraphQL POST as a read, not a write"),
               "verb_tamper": ("validators.verb_tamper.try_mutating_methods",
                               "also sends PUT/PATCH/DELETE to an endpoint that refuses GET or POST "
                               "(each still needs validators.allow_mutating_replay)"),
               "cross_identity": ("validators.cross_identity.role_header_variant",
                                  "also sends a denied low-privilege request to an admin function "
                                  "with a role header (X-Role: admin ...)")}
# Legs that need a callback listener (validators.oob_callbacks_enabled): leg -> every
# case needs one (True), or only the out-of-band cases do and the in-band ones run.
CALLBACK_LEGS = {"ssrf": True, "jndi_injection": True, "xxe": False, "command_injection": False,
                 "jwt_forge": False, "argument_option": False, "page_directives": False,
                 "upload_tools": True, "remote_include": True, "assistant_tools": False,
                 "reach_metadata": True, "reach_services": True, "reach_protocols": True, "reach_filter": True}


@dataclass(frozen=True)
class Guardrail:
    code: str
    setting: str = ""
    reason: str = ""
    unlockable: bool = True
    consequence: str = ""
    required: int | None = None

    def to_dict(self) -> dict:
        return {"code": self.code, "setting": self.setting, "reason": self.reason[:300],
                "unlockable": self.unlockable, "consequence": self.consequence,
                "required": self.required, "unlock": unlock_text(self)}

    @classmethod
    def from_dict(cls, data) -> "Guardrail | None":
        if isinstance(data, Guardrail):
            return data
        if not isinstance(data, dict) or not data.get("code"):
            return None
        return cls(code=str(data["code"]), setting=str(data.get("setting") or ""),
                   reason=str(data.get("reason") or ""), unlockable=bool(data.get("unlockable", True)),
                   consequence=str(data.get("consequence") or ""), required=data.get("required"))


def make(code: str, *, check: str = "", setting: str | None = None, reason: str = "",
         required: int | None = None, consequence: str | None = None) -> Guardrail:
    """A Guardrail with the code's default setting (`{check}` filled in) and consequence."""
    default_setting, unlockable, default_consequence = CODES.get(code, CODES["policy_other"])
    if setting is None:
        setting = default_setting.replace("{check}", check) if (check or "{check}" not in default_setting) else ""
    return Guardrail(code=code, setting=setting, reason=reason, unlockable=unlockable and bool(setting),
                     consequence=default_consequence if consequence is None else consequence,
                     required=required)


def finding_limit(gate, finding_id: str | None, check: str, need: int) -> Guardrail | None:
    """The finding's shared limit as what holds `need` writes of `check`; None when its own ceiling does."""
    try:
        reason = gate.finding_limit(finding_id, check, need)
    except Exception:  # boundary: an unreadable gate: the caller names the ceiling, as it did
        return None
    return make("finding_limit", reason=reason) if reason else None


def writes_open(config, gate, check: str, least: int) -> bool:
    """Whether the gate settings let `check` send the `least` writes that one case of it takes."""
    return bool(config is not None and config.allow_mutating_replay and check in (config.mutating_ceiling_by_check or {})
                and gate.mutating_headroom(None, check)[2] >= least)


def unlock_text(g: Guardrail) -> str:
    """One line on what would allow the check; never a verdict."""
    if not g.unlockable or not g.setting:
        return "no setting allows this"
    where = f"in {LOCAL_CONFIG} (never config.yaml)"
    if g.code == "scope":
        return f"add the host to the run's scope (the job's allowed_hosts, or `{g.setting}` {where})"
    if g.code == "target_policy":
        return f"change the target request policy (`{g.setting}`, transport.captured_only) {where}"
    if g.code in ("ceiling_missing", "ceiling_too_low", "ceiling_reached", "run_budget", "burst_limit"):
        value = f" >= {g.required}" if g.required else " (raise it)"
        return f"set `{g.setting}`{value} {where}"
    return f"set `{g.setting}: true` {where}"


# ---------------------------------------------------------------------------
# Producers
# ---------------------------------------------------------------------------

_CEILING_NAME = re.compile(r"mutating_ceiling_by_check\.([a-z_]+)")
_REQUIRED = re.compile(r">=\s*(\d+)")


def _ceiling(gate_config, leg: str) -> tuple[bool, int]:
    """(explicit entry present, effective ceiling) for `leg` under `gate_config`."""
    table = dict(getattr(gate_config, "mutating_ceiling_by_check", None) or {})
    per_finding = int(getattr(gate_config, "max_mutating_requests_per_finding", 1) or 0)
    value = table.get(leg)
    return value is not None, min(int(value if value is not None else per_finding), HARD_MAX_CEILING)


def _mutating(reason: str, leg: str, gate_config) -> Guardrail:
    """Which write guardrail a mutating readiness refusal is: the owner flag, the
    replay switch, or the per-check ceiling (missing, too low, or spent)."""
    if "query_as_read" in reason and not getattr(gate_config, "allow_mutating_replay", False):
        setting, _ = OWNER_FLAGS["graphql_authz"]
        return make("owner_flag", setting=setting, reason=reason,
                    consequence=OWNER_FLAGS["graphql_authz"][1] + "; or set "
                    "validators.allow_mutating_replay, which sends it as a write")
    if gate_config is None or not getattr(gate_config, "allow_mutating_replay", False):
        return make("mutating_replay_off", reason=reason)
    named = _CEILING_NAME.search(reason)
    leg = named.group(1) if named else leg
    wanted = _REQUIRED.search(reason)
    required = int(wanted.group(1)) if wanted else CEILING_LEGS.get(leg, (1, False))[0]
    present, effective = _ceiling(gate_config, leg)
    code = ("ceiling_missing" if not present else
            "ceiling_too_low" if effective < required else "ceiling_reached")
    return make(code, check=leg, reason=reason, required=required)


def from_readiness(decision: dict, check=None, *, gate_config=None,
                   disabled_setting: str = "") -> Guardrail | None:
    """The guardrail behind a readiness decision, or None when it is not one.
    `disabled_setting` is the config key that names the leg false (validators.<leg>.enabled,
    or validators.enabled); "" when the leg is simply not registered (not a guardrail)."""
    if not isinstance(decision, dict):
        return None
    status, code = decision.get("status"), decision.get("reason_code") or ""
    reason = str(decision.get("reason") or "")
    leg = getattr(check, "confirmation", "") or (check if isinstance(check, str) else "")
    if status == "disabled":
        if code == "active_disabled":
            return make("active_disabled", reason=reason)
        if disabled_setting:
            return make("check_disabled", check=leg, setting=disabled_setting, reason=reason)
        return None
    if status == "needs_prerequisite" and "validators.oob_callbacks_enabled" in reason:
        return make("callbacks_disabled", reason=reason)
    if status != "policy_denied":
        return None
    if code == "scope_rejected":
        return make("scope", reason=reason)
    if code.startswith("mutating_") or "allow_mutating_replay" in reason or "mutating_ceiling" in reason:
        return _mutating(reason, leg, gate_config)
    return make("policy_other", reason=reason)


def from_authorization(decision, *, reason: str | None = None) -> Guardrail | None:
    """The guardrail an `AuthorizationDecision` refusal carries; None when allowed or
    when the refusal names none (a binary body, a transport fault)."""
    if decision is None or getattr(decision, "allowed", True):
        return None
    code = getattr(decision, "guardrail_code", "") or ""
    if not code:
        return None
    text = getattr(decision, "reason", "") if reason is None else reason
    required = None
    if code in ("ceiling_reached", "ceiling_too_low", "ceiling_missing"):
        wanted = _REQUIRED.search(text or "")
        required = int(wanted.group(1)) if wanted else None
    return make(code, setting=getattr(decision, "setting", "") or None, reason=text or "",
                required=required)


def from_outcome(outcome) -> dict | None:
    """The guardrail dict an ExecutionOutcome carries (None for a send or a non-guardrail refusal)."""
    value = getattr(outcome, "guardrail", None)
    return value if isinstance(value, dict) and value.get("code") else None


def burst_clamped(decision, requested: int) -> Guardrail | None:
    """For a leg: an allowed burst the operator ceiling clamped below what the race
    needs (`requested`, at least 2). The decision itself is unchanged."""
    if decision is None or not getattr(decision, "allowed", False):
        return from_authorization(decision)
    got = int(getattr(decision, "allowed_burst_size", 1) or 0)
    if requested >= 2 and got < 2:
        return make("burst_limit", required=requested,
                    reason=f"a race needs {requested} concurrent copies; validators.max_burst_size "
                           f"allows {got}")
    return None


# ---------------------------------------------------------------------------
# Grouping (ledger, handoff, job result)
# ---------------------------------------------------------------------------

@dataclass
class Groups:
    """Guardrail rows grouped by (setting, code)."""
    _groups: dict = field(default_factory=dict)

    def add(self, guardrail, *, check: str = "", example: str = "", cells: int = 0,
            sends: int = 0) -> None:
        g = Guardrail.from_dict(guardrail)
        if g is None:
            return
        key = (g.setting or "", g.code)
        row = self._groups.get(key)
        if row is None:
            row = self._groups[key] = {**g.to_dict(), "checks": [], "cells": 0, "sends": 0,
                                       "examples": []}
        if g.required and (row.get("required") or 0) < g.required:
            row["required"] = g.required
            row["unlock"] = unlock_text(Guardrail.from_dict(row) or g)
        if check and check not in row["checks"]:
            row["checks"].append(check)
            row["checks"].sort()
        row["cells"] += int(cells or 0)
        row["sends"] += int(sends or 0)
        if example and example not in row["examples"] and len(row["examples"]) < _EXAMPLES:
            row["examples"].append(example)

    def merge(self, groups) -> None:
        for row in groups or ():
            if not isinstance(row, dict):
                continue
            checks = row.get("checks") or [""]
            for i, check in enumerate(checks):
                self.add(row, check=check, cells=row.get("cells", 0) if i == 0 else 0,
                         sends=row.get("sends", 0) if i == 0 else 0)
            for example in row.get("examples") or ():
                self.add(row, example=example)

    def as_list(self) -> list[dict]:
        return sorted((dict(r, checks=list(r["checks"]), examples=list(r["examples"]))
                       for r in self._groups.values()),
                      key=lambda r: (not r["unlockable"], -(r["cells"] + r["sends"]),
                                     r["setting"], r["code"]))

    def __bool__(self) -> bool:
        return bool(self._groups)


def group_rows(rows, *, example_of=None) -> list[dict]:
    """Ledger rows (each with a `guardrail`) grouped by setting; `example_of(row)`
    gives the redacted endpoint example (default: the row's endpoint)."""
    groups = Groups()
    for row in rows or ():
        if not row.get("guardrail"):
            continue
        example = example_of(row) if example_of else str(row.get("endpoint") or "")
        groups.add(row["guardrail"], check=str(row.get("check") or ""), example=example,
                   cells=1, sends=int(row.get("fresh_sends") or 0))
    return groups.as_list()


# ---------------------------------------------------------------------------
# Run-start preflight: from the configuration only; sends nothing
# ---------------------------------------------------------------------------

def preflight(*, gate_config, active_enabled: bool, registered: dict,
              disabled: dict) -> dict:
    """Every leg the configuration will keep from running this run, grouped by setting.

    `registered`: {leg name: validator} (a validator's `active` attribute marks an
    active leg). `disabled`: {leg name: config key} for legs the configuration names
    off (validators.<leg>.enabled false, or validators.enabled false). Pure: reads
    the arguments only."""
    groups = Groups()
    held: set[str] = set()

    def hold(guardrail, leg):
        groups.add(guardrail, check=leg)
        held.add(leg)

    for leg, setting in sorted((disabled or {}).items()):
        hold(make("check_disabled", check=leg, setting=setting,
                  reason="the leg is off in the configuration"), leg)
    mutating_on = bool(getattr(gate_config, "allow_mutating_replay", False))
    burst = int(getattr(gate_config, "max_burst_size", 1) or 0)
    for leg, validator in sorted((registered or {}).items()):
        if leg in (disabled or {}):
            continue
        if getattr(validator, "active", False) and not active_enabled:
            hold(make("active_disabled", reason="active validation is off"), leg)
        if leg == "graphql_authz" and not mutating_on and not getattr(gate_config, "graphql_query_as_read", False):
            setting, decides = OWNER_FLAGS[leg]
            hold(make("owner_flag", setting=setting, consequence=decides,
                      reason="a POSTed query is a write unless the owner flag reads it as a read"), leg)
        if leg in MUTATING_LEGS and not mutating_on:
            hold(make("mutating_replay_off", reason="every case of this leg is a write"), leg)
        elif leg in PARTIAL_WRITE_LEGS and not mutating_on:
            groups.add(make("mutating_replay_off", reason="write cases of these legs (reads still run)"),
                       check=leg + " (write cases)")
        if leg in CEILING_LEGS:
            required, explicit = CEILING_LEGS[leg]
            present, effective = _ceiling(gate_config, leg)
            if (explicit and not present) or (not present and effective < required):
                hold(make("ceiling_missing", check=leg, required=required), leg)
            elif effective < required:
                hold(make("ceiling_too_low", check=leg, required=required), leg)
        if leg == "verb_tamper" and getattr(validator, "try_mutating_methods", True) is False:
            setting, decides = OWNER_FLAGS[leg]
            groups.add(make("owner_flag", setting=setting, consequence=decides,
                            reason="the mutating-method cases are off; the safe methods still run"),
                       check=leg + " (mutating methods)")
        if leg == "cross_identity" and getattr(validator, "role_header_variant", True) is False:
            setting, decides = OWNER_FLAGS[leg]
            groups.add(make("owner_flag", setting=setting, consequence=decides,
                            reason="the role-header variant is off; the plain check still runs"),
                       check=leg + " (role headers)")
        if leg in CALLBACK_LEGS and getattr(validator, "oob_callbacks_enabled", True) is False:
            if CALLBACK_LEGS[leg]:
                hold(make("callbacks_disabled", reason="every case of this leg needs a callback"), leg)
            else:
                groups.add(make("callbacks_disabled", reason="callback cases of these legs (in-band "
                                                             "cases still run)"),
                           check=leg + " (callback cases)")
        if leg in BURST_LEGS and burst < 2:
            hold(make("burst_limit", required=2, reason="a race needs at least 2 concurrent copies"), leg)
    return {"count": len(held), "legs": sorted(held), "groups": groups.as_list(),
            "note": "from the configuration before testing; nothing was sent"}


# ---------------------------------------------------------------------------
# Rendering (run handoff, report section)
# ---------------------------------------------------------------------------

def _md(text) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def checks_text(group: dict) -> str:
    """A group's checks for a line of text: the names, or past COLLAPSE_CHECKS a count
    (the JSON keeps the names)."""
    checks = list(group.get("checks") or [])
    if len(checks) > COLLAPSE_CHECKS:
        return f"{len(checks)} checks (names in the JSON)"
    return ", ".join(checks) or "unnamed checks"


def render_lines(groups, *, heading_level: str = "###", limit: int = 25) -> list[str]:
    """The guardrail section: the heading, then one line per group naming the
    setting and what turning it on does. Says "nothing held back" when empty."""
    lines = [f"{heading_level} {HEADING}", ""]
    groups = [g for g in (groups or ()) if isinstance(g, dict)]
    if not groups:
        lines += ["_Nothing held back by a guardrail in this run._", ""]
        return lines
    lines.append(f"These checks were not tested. Change settings only in `{LOCAL_CONFIG}`, "
                 "never in config.yaml.")
    lines.append("")
    for g in groups[:limit]:
        checks = checks_text(g)
        counts = []
        if g.get("cells"):
            counts.append(f"{g['cells']} cell(s)")
        if g.get("sends"):
            counts.append(f"{g['sends']} send(s) refused")
        name = f"`{_md(g.get('setting'))}`" if g.get("setting") else f"{_md(g.get('code'))} (fixed)"
        lines.append(f"- {name} [{_md(g.get('code'))}]: {_md(checks)}"
                     + (f" ({', '.join(counts)})" if counts else "")
                     + (f". To allow: {_md(g.get('unlock'))}; turning it on {_md(g.get('consequence'))}."
                        if g.get("unlockable") else f". Fixed: {_md(g.get('consequence'))}."))
        if g.get("examples"):
            lines.append("  - e.g. " + ", ".join(f"`{_md(e)}`" for e in g["examples"]))
    lines.append("")
    return lines
